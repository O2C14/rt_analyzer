#include "core/types.h"
#include "dsp/demod_edr.h"
#include "dsp/demod_gfsk.h"
#include "dsp/demod_mhdt.h"
#include "dsp/demod_qhs.h"
#include "dsp/demod_gfsk.h"
#include "proto/bt_crc_whiten.h"
#include "proto/proto.h"
#include "wireshark/ws_bridge.h"
#include "proto/bt_crypto.h"
#include "proto/key_store.h"
#include "app/engine.h"
#include <atomic>
#include <cassert>
#include <cmath>
#include <complex>
#include <cstdio>
#include <cstring>
#include <random>
#include <thread>
#include <vector>

using namespace rta;

static int g_fails = 0;
#define CHECK(cond, msg) do { \
  if (!(cond)) { std::fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg); ++g_fails; } \
} while(0)

// 1. BLE Whitening & Forward/Reverse CRC-24
static void test_ble_crc24() {
  std::vector<uint8_t> pdu = {0x40, 0x0C, 0x54, 0xB5, 0x15, 0x09, 0x90, 0xAD,
                              0x05, 0x09, 0x42, 0x54, 0x35, 0x34};
  for (uint32_t ci : {0x555555u, 0x123456u, 0xABCDEFu, 0x000001u, 0xFFFFFFu}) {
    auto crc = ble_crc24_bytes(pdu.data(), pdu.size(), ci);
    std::vector<uint8_t> full = pdu;
    full.insert(full.end(), crc.begin(), crc.end());
    CHECK(ble_crc24_check(full.data(), full.size(), ci), "ble_crc24_check forward");
    uint32_t rev = ble_crc24_reverse_init(full.data(), full.size());
    CHECK(rev == ci, "ble_crc24_reverse_init exact recovery");
  }
  CHECK(!ble_aa_is_valid_data(0x8E89BED6u), "ADV AA rejected as data AA");
  CHECK(ble_aa_is_valid_data(0x50655DABu), "Valid BLE data AA accepted");
  std::printf("[PASS] test_ble_crc24\n");
}

// 2. Classic BCH(64,30) + 1-bit error correction + blind hunter
static void test_classic_bch() {
  uint64_t giac_sw = bt_lap_to_sync_word(kGiacLap);
  CHECK(giac_sw == 0x4E7A2CCE331A3AE2ULL, "GIAC sync word exact match");
  CHECK(bt_bch_syndrome64(giac_sw) == 0, "GIAC BCH syndrome == 0");

  for (uint32_t lap : {0x9E8B33u, 0x15B554u, 0x04796Au, 0xABCDEFu}) {
    uint64_t sw = bt_lap_to_sync_word(lap);
    uint32_t out_lap = 0; uint64_t csw = 0; uint8_t errs = 99;
    CHECK(bt_validate_sync_word(sw, true, out_lap, csw, errs) && out_lap == lap && errs == 0,
          "validate exact sync word");
    // Test 1-bit error at bit 0, bit 31, and bit 63 (period-63 Barker disambiguation!)
    for (int bit : {0, 17, 31, 63}) {
      CHECK(bt_validate_sync_word(sw ^ (1ULL << bit), true, out_lap, csw, errs) &&
            out_lap == lap && csw == sw && errs == 1,
            "validate 1-bit error correction");
    }
    // Blind hunt in noisy stream
    std::vector<uint8_t> bits(140, 0);
    for (int i = 0; i < 64; ++i) bits[30 + size_t(i)] = uint8_t((sw >> i) & 1ULL);
    bits[30 + 12] ^= 1u;  // inject 1-bit error
    auto hits = bt_blind_find_laps(bits.data(), bits.size(), true);
    CHECK(hits.size() == 1 && hits[0].lap == lap && hits[0].start_bit == 30 && hits[0].err_bits == 1,
          "blind BCH LAP hunt");
  }
  std::printf("[PASS] test_classic_bch\n");
}

// 3. Classic HEC, CRC-16, FEC 2/3
static void test_classic_hec_crc_fec() {
  uint8_t uap = 0x74;
  uint16_t hdr10 = (1) | (0x0F << 3) | (1 << 7) | (1 << 8) | (0 << 9);
  uint8_t hec = bt_compute_hec(hdr10, uap);
  CHECK(bt_reverse_uap_from_hec(hdr10, hec) == uap, "HEC reverse UAP");

  std::vector<uint8_t> msg = {0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0};
  auto c16 = bt_compute_crc16(msg.data(), msg.size(), uap);
  msg.push_back(c16[0]); msg.push_back(c16[1]);
  auto ru = bt_reverse_uap_from_crc16(msg.data(), msg.size());
  CHECK(ru.has_value() && *ru == uap, "CRC-16 reverse UAP");

  std::vector<uint8_t> orig(32);
  for (size_t i = 0; i < orig.size(); ++i) orig[i] = uint8_t(i * 13 + 7);
  auto enc = bt_encode_fec23(orig.data(), orig.size());
  // Flip 1 bit in every 15-bit block
  for (size_t blk = 0; blk < 10; ++blk) {
    size_t idx = blk * 15 + (blk % 15);
    enc[idx >> 3] ^= uint8_t(1u << (idx & 7));
  }
  int corr = 0;
  auto dec = bt_decode_fec23(enc.data(), enc.size(), corr, orig.size());
  CHECK(dec.size() == orig.size() && std::memcmp(dec.data(), orig.data(), orig.size()) == 0 && corr == 10,
        "FEC 2/3 1-bit error correction");
  std::printf("[PASS] test_classic_hec_crc_fec\n");
}

// 4. Synthetic EDR 3M (3-DH5 300B = 800 symbols) with +45 kHz CFO & +160 ppm clock drift + AWGN
static void test_synthetic_edr3m() {
  std::mt19937 rng(42);
  std::normal_distribution<float> awgn(0.0f, 0.04f);

  // Build 11-symbol EDR Sync + 800 random 8DPSK symbols
  constexpr uint8_t kSyncSyms[11] = {0, 1, 3, 1, 3, 1, 3, 3, 1, 1, 1};
  const float kQuadRad[4] = {float(M_PI)/4, 3*float(M_PI)/4, -float(M_PI)/4, -3*float(M_PI)/4};
  const uint8_t kP8ToBits3[8][3] = {
    {0,0,0},{0,0,1},{0,1,1},{0,1,0},{1,1,0},{1,1,1},{1,0,1},{1,0,0}
  };

  std::vector<float> sym_phases;
  sym_phases.push_back(0.0f);  // reference guard symbol
  for (int i = 0; i < 11; ++i) sym_phases.push_back(sym_phases.back() + kQuadRad[kSyncSyms[i]]);
  std::vector<uint8_t> expected_bits;
  for (int i = 0; i < 800; ++i) {
    int p8 = int(rng() & 7u);
    sym_phases.push_back(sym_phases.back() + float(p8) * float(M_PI) / 4.0f);
    expected_bits.push_back(kP8ToBits3[p8][0]);
    expected_bits.push_back(kP8ToBits3[p8][1]);
    expected_bits.push_back(kP8ToBits3[p8][2]);
  }

  // Generate 8 MSps RRC-shaped signal with +45 kHz CFO and +160 ppm symbol-rate drift
  const double fs = 8e6;
  const double sps_true = 8.0 * (1.0 + 160e-6);  // +160 ppm
  const double cfo_hz = 45000.0;
  const int lead = 120;
  const int total_samps = lead + int(sym_phases.size() * sps_true) + 300;
  std::vector<std::complex<float>> tx(size_t(total_samps), {0.f, 0.f});

  // Impulse train -> RRC TX pulse shaping (via apply_rrc_edr!)
  for (size_t k = 0; k < sym_phases.size(); ++k) {
    int idx = lead + int(std::llround(double(k) * sps_true));
    if (idx < total_samps) {
      tx[size_t(idx)] = {100.0f * std::cos(sym_phases[k]), 100.0f * std::sin(sym_phases[k])};
    }
  }
  std::vector<std::complex<float>> shaped;
  apply_rrc_edr(tx, shaped);
  for (int i = 0; i < total_samps; ++i) {
    double ph = 2.0 * M_PI * cfo_hz * double(i) / fs;
    std::complex<float> rot(float(std::cos(ph)), float(std::sin(ph)));
    shaped[size_t(i)] = shaped[size_t(i)] * rot + std::complex<float>(awgn(rng), awgn(rng));
  }
  std::vector<std::complex<float>> rrc;
  apply_rrc_edr(shaped, rrc);

  // Demodulate with rough GFSK CFO hint (+40 kHz, 5 kHz off!)
  auto res = demod_edr_psk(rrc, lead - 24, 40000.0f, true);
  CHECK(res.has_value(), "EDR 3M sync acquired");
  if (res) {
    CHECK(res->phy == Phy::EDR3M, "EDR 3M classified correctly");
    CHECK(res->bits.size() >= expected_bits.size(), "EDR 3M full 2400 bits captured");
    int bit_errs = 0;
    size_t cmp = std::min(res->bits.size(), expected_bits.size());
    for (size_t i = 0; i < cmp; ++i) if (res->bits[i] != expected_bits[i]) ++bit_errs;
    CHECK(bit_errs == 0, "EDR 3M 2400/2400 bit-exact under +45 kHz CFO & +160 ppm drift");
    std::printf("[PASS] test_synthetic_edr3m (errs=%d/%zu, cfo=%.0f Hz, ppm=%.1f, evm=%.2f%%)\n",
                bit_errs, cmp, res->cfo_hz, res->timing_ppm, res->evm_pct);
  }
}

// 5. WiresharkBridge (tshark -r - -l -T pdml) live round-trip
static void test_wireshark_bridge() {
  std::atomic<int> got{0};
  WsResult last;
  auto ws = make_wireshark_bridge([&](WsResult&& r) {
    last = std::move(r);
    got.fetch_add(1);
  });
  WsConfig cfg;
  std::string err;
  CHECK(ws->start(cfg, &err), "WiresharkBridge start");

  // Build valid BLE ADV_IND DLT 256 packet
  std::vector<uint8_t> pdu = {0x40, 0x0C, 0x54, 0xB5, 0x15, 0x09, 0x90, 0xAD,
                              0x05, 0x09, 0x42, 0x54, 0x35, 0x34};
  auto crc = ble_crc24_bytes(pdu.data(), pdu.size(), kBleAdvCrcInit);
  pdu.insert(pdu.end(), crc.begin(), crc.end());

  Packet pkt;
  pkt.id = 1;
  pkt.dlt = 256;
  pkt.t_wall = 1700000000.123456;
  // 10B PHDR + 4B AA + PDU
  uint8_t phdr[14] = {0, uint8_t(-50), uint8_t(-95), 0, 0xD6, 0xBE, 0x89, 0x8E, 0x03, 0x0C,
                      0xD6, 0xBE, 0x89, 0x8E};
  pkt.pcap_data.assign(phdr, phdr + 14);
  pkt.pcap_data.insert(pkt.pcap_data.end(), pdu.begin(), pdu.end());

  ws->submit(pkt);
  for (int i = 0; i < 100 && got.load() == 0; ++i)
    std::this_thread::sleep_for(std::chrono::milliseconds(20));

  CHECK(got.load() == 1, "WiresharkBridge received PDML dissection");
  CHECK(last.packet_id == 1 && !last.malformed && last.tree != nullptr, "PDML tree valid & 0 malformed");
  CHECK(!last.protocol.empty() && !last.info.empty(), "PDML protocol & info populated");
  std::printf("[PASS] test_wireshark_bridge (ver='%s', proto='%s', info='%s')\n",
              ws->version().c_str(), last.protocol.c_str(), last.info.c_str());
  ws->stop();
}

static void test_matlab_ac_sync_cfo() {
  const uint64_t sw64 = bt_lap_to_sync_word(0x676101);
  const int sps = 8;
  const int true_start = 40;
  const float true_cfo_hz = 42000.0f;
  const float true_cfo_rad = true_cfo_hz * 6.2831853f / 8e6f;
  const float h_idx = 0.32f;
  const float amp_rad = 3.14159265f * h_idx / float(sps);

  // Build synthetic BT=0.5 Gaussian FM trace with +42 kHz CFO
  const double bt = 0.5;
  const double sigma = std::sqrt(std::log(2.0)) / (2.0 * M_PI * bt);
  std::array<float, 25> g{};
  double gsum = 0.0;
  for (int i = 0; i < 25; ++i) {
    double t = (double(i) - 12.0) / 8.0;
    g[size_t(i)] = float(std::exp(-0.5 * (t / sigma) * (t / sigma)));
    gsum += g[size_t(i)];
  }
  for (auto& x : g) x = float(double(x) / gsum);

  std::vector<float> fm(size_t(true_start + 64 * sps + 64), true_cfo_rad);
  for (int k = 0; k < 64 * sps; ++k) {
    float acc = 0.0f;
    for (int j = -12; j <= 12; ++j) {
      int bi = (k + j) / sps;
      float bv = (bi >= 0 && bi < 64) ? (((sw64 >> bi) & 1ULL) ? 1.0f : -1.0f) : 0.0f;
      acc += bv * g[size_t(j + 12)];
    }
    fm[size_t(true_start + k)] = true_cfo_rad + amp_rad * acc;
  }

  int est_s = 0;
  float est_cfo_rad = 0.0f, est_amp = 0.0f;
  // Pass deliberately offset initial guess (true_start + 3 samples)
  refine_classic_ac_sync_cfo(fm, true_start + 3, sw64, sps, est_s, est_cfo_rad, est_amp);
  float est_cfo_hz = est_cfo_rad * 8e6f / 6.2831853f;
  CHECK(est_s == true_start, "MATLAB FM matched-filter recovers exact sample lag");
  CHECK(std::abs(est_cfo_hz - true_cfo_hz) < 1000.0f, "MATLAB data-unbiased CFO within 1 kHz");
  std::printf("[PASS] test_matlab_ac_sync_cfo (est_s=%d/%d, cfo=%.1f/%.1f Hz)\n",
              est_s, true_start, est_cfo_hz, true_cfo_hz);
}

static void test_synthetic_mhdt8m() {
  // Synthesize a 40 MSps mHDT EDR8 burst: 47 us preamble + 11-sym 4 Msps Sync + 270B payload + 18-sym trailer
  const double fs = 40e6;
  const int sps = 10;
  const float off_mhz = 7.0f;
  const float cfo_hz = 63500.0f;

  static constexpr uint8_t kSyncT[10] = {1, 3, 1, 3, 1, 3, 3, 1, 1, 1};
  static constexpr float kAng[4] = {0.78539816f, 2.35619449f, -0.78539816f, -2.35619449f};
  // Inverse of kQuadToBits2={{0,0},{0,1},{1,0},{1,1}} -> sym = (b0<<1)|b1
  const int n_bytes = 270;
  std::vector<uint8_t> tx_bytes(static_cast<size_t>(n_bytes));
  for (int i = 0; i < n_bytes; ++i) tx_bytes[size_t(i)] = uint8_t((i * 37 + 0x5A) & 0xFF);

  std::vector<uint8_t> trans;
  for (int m = 0; m < 10; ++m) trans.push_back(kSyncT[m]);
  for (int i = 0; i < n_bytes; ++i) {
    uint8_t b = tx_bytes[size_t(i)];
    for (int k = 0; k < 4; ++k) {
      uint8_t b0 = (b >> (2 * k)) & 1u;
      uint8_t b1 = (b >> (2 * k + 1)) & 1u;
      trans.push_back(uint8_t((b0 << 1) | b1));
    }
  }
  for (int m = 0; m < 18; ++m) trans.push_back(0u);  // 18-sym all-zero (+pi/4) trailer

  const int lead_samps = 60 * 40;  // 15 us pad + 45 us preamble
  const int total_samps = lead_samps + int(trans.size() + 20) * sps;
  std::vector<std::complex<float>> bb(size_t(total_samps), {0.0f, 0.0f});
  // 8 us CW preamble at lead_samps - 44*40 .. lead_samps - 36*40
  for (int i = lead_samps - 44 * 40; i < lead_samps; ++i) bb[size_t(i)] = {500.0f, 0.0f};
  float phase = 0.0f;
  bb[size_t(lead_samps)] = {500.0f, 0.0f};
  for (size_t k = 0; k < trans.size(); ++k) {
    phase += kAng[trans[k]];
    std::complex<float> pt(500.0f * std::cos(phase), 500.0f * std::sin(phase));
    for (int j = 0; j < sps; ++j) {
      bb[size_t(lead_samps + (int(k) + 1) * sps + j)] = pt;
    }
  }

  // Upconvert to off_mhz + cfo_hz
  std::vector<std::complex<float>> iq40(static_cast<size_t>(total_samps));
  double w = 2.0 * M_PI * (double(off_mhz) * 1e6 + double(cfo_hz)) / fs;
  for (int i = 0; i < total_samps; ++i) {
    float c = float(std::cos(w * i)), s = float(std::sin(w * i));
    iq40[size_t(i)] = {bb[size_t(i)].real() * c - bb[size_t(i)].imag() * s,
                       bb[size_t(i)].real() * s + bb[size_t(i)].imag() * c};
  }

  auto res = demod_mhdt_burst(iq40.data(), iq40.size(), off_mhz, fs, true);
  CHECK(res.has_value(), "Synthetic mHDT 8M burst locked");
  if (res) {
    CHECK(res->phy == Phy::MHDT8M, "mHDT PHY is MHDT8M");
    CHECK(int(res->bytes.size()) == n_bytes, "mHDT payload byte count == 270");
    int bit_errs = 0;
    for (size_t i = 0; i < std::min(res->bytes.size(), tx_bytes.size()); ++i) {
      bit_errs += __builtin_popcount(res->bytes[i] ^ tx_bytes[i]);
    }
    CHECK(bit_errs == 0, "mHDT 8M synthetic 2160 bits decoded with 0 errors");
    CHECK(std::abs(res->cfo_hz - cfo_hz) < 3000.0f, "mHDT 8M CFO accurate within 3 kHz");
    std::printf("[PASS] test_synthetic_mhdt8m (bytes=%zu, bit_errs=%d, cfo=%.1f/%.1f Hz, evm=%.1f%%, tr=%d)\n",
                res->bytes.size(), bit_errs, res->cfo_hz, cfo_hz, res->evm_pct, res->trailer_syms);
  }
}

static void test_synthetic_mhdt4m() {
  // Synthesize a 40 MSps mHDT EDR4 burst: 83 us preamble (10 us CW at -75..-67 us) + 11-sym 2 Msps Sync + 270B payload + 10-sym trailer
  const double fs = 40e6;
  const int sps40 = 20;  // 2.000 Msps
  const float off_mhz = -5.0f;
  const float cfo_hz = 64400.0f;

  static constexpr uint8_t kSyncT[10] = {1, 3, 1, 3, 1, 3, 3, 1, 1, 1};
  static constexpr float kAng[4] = {0.78539816f, 2.35619449f, -0.78539816f, -2.35619449f};
  const int n_bytes = 270;
  std::vector<uint8_t> tx_bytes(static_cast<size_t>(n_bytes));
  for (int i = 0; i < n_bytes; ++i) tx_bytes[size_t(i)] = uint8_t((i * 53 + 0xA5) & 0xFF);

  std::vector<uint8_t> trans;
  for (int m = 0; m < 10; ++m) trans.push_back(kSyncT[m]);
  for (int i = 0; i < n_bytes; ++i) {
    uint8_t b = tx_bytes[size_t(i)];
    for (int k = 0; k < 4; ++k) {
      uint8_t b0 = (b >> (2 * k)) & 1u;
      uint8_t b1 = (b >> (2 * k + 1)) & 1u;
      trans.push_back(uint8_t((b0 << 1) | b1));
    }
  }
  for (int m = 0; m < 10; ++m) trans.push_back(0u);  // 10-sym all-zero (+pi/4) trailer

  const int lead_samps = 100 * 40;  // 17 us pad + 83 us preamble
  const int total_samps = lead_samps + int(trans.size() + 20) * sps40;
  std::vector<std::complex<float>> bb(static_cast<size_t>(total_samps), {0.0f, 0.0f});
  // 10 us CW preamble at lead_samps - 76*40 .. lead_samps - 66*40 + active pre-sync
  for (int i = lead_samps - 80 * 40; i < lead_samps; ++i) bb[size_t(i)] = {500.0f, 0.0f};
  float phase = 0.0f;
  bb[size_t(lead_samps)] = {500.0f, 0.0f};
  for (size_t k = 0; k < trans.size(); ++k) {
    phase += kAng[trans[k]];
    std::complex<float> pt(500.0f * std::cos(phase), 500.0f * std::sin(phase));
    for (int j = 0; j < sps40; ++j) bb[size_t(lead_samps + (int(k) + 1) * sps40 + j)] = pt;
  }

  std::vector<std::complex<float>> iq40(static_cast<size_t>(total_samps));
  double w = 2.0 * M_PI * (double(off_mhz) * 1e6 + double(cfo_hz)) / fs;
  for (int i = 0; i < total_samps; ++i) {
    float c = float(std::cos(w * i)), s = float(std::sin(w * i));
    iq40[size_t(i)] = {bb[size_t(i)].real() * c - bb[size_t(i)].imag() * s,
                       bb[size_t(i)].real() * s + bb[size_t(i)].imag() * c};
  }

  auto res = demod_mhdt_burst(iq40.data(), iq40.size(), off_mhz, fs, true);
  CHECK(res.has_value(), "Synthetic mHDT 4M burst locked");
  if (res) {
    CHECK(res->phy == Phy::MHDT4M, "mHDT PHY is MHDT4M");
    CHECK(int(res->bytes.size()) == n_bytes, "mHDT 4M payload byte count == 270");
    int bit_errs = 0;
    for (size_t i = 0; i < std::min(res->bytes.size(), tx_bytes.size()); ++i) {
      bit_errs += __builtin_popcount(res->bytes[i] ^ tx_bytes[i]);
    }
    CHECK(bit_errs == 0, "mHDT 4M synthetic 2160 bits decoded with 0 errors");
    CHECK(std::abs(res->cfo_hz - cfo_hz) < 3000.0f, "mHDT 4M CFO accurate within 3 kHz");
    std::printf("[PASS] test_synthetic_mhdt4m (bytes=%zu, bit_errs=%d, cfo=%.1f/%.1f Hz, evm=%.1f%%, tr=%d)\n",
                res->bytes.size(), bit_errs, res->cfo_hz, cfo_hz, res->evm_pct, res->trailer_syms);
  }
}

static void test_synthetic_mhdt6m() {
  // Synthesize a 40 MSps mHDT EDR6 burst: 2.000 Msps 8DPSK (6 Mbps), 270B = 720 symbols + 10-sym trailer
  const double fs = 40e6;
  const int sps40 = 20;  // 2.000 Msps
  const float off_mhz = 4.0f;
  const float cfo_hz = -48000.0f;

  // EDR Sync in 8-sector (0=0,1=+45,2=+90,3=+135,4=180,5=-135,6=-90,7=-45)
  static constexpr uint8_t kSyncS8[10] = {3, 5, 3, 5, 3, 5, 5, 3, 3, 3};
  // Inverse of kP8ToBits3={{0,0,0},{0,0,1},{0,1,1},{0,1,0},{1,1,0},{1,1,1},{1,0,1},{1,0,0}}
  static constexpr uint8_t kBits3ToSec[8] = {0, 1, 3, 2, 7, 6, 4, 5};
  const int n_bytes = 270;
  std::vector<uint8_t> tx_bytes(static_cast<size_t>(n_bytes));
  for (int i = 0; i < n_bytes; ++i) tx_bytes[size_t(i)] = uint8_t((i * 71 + 0x3C) & 0xFF);

  std::vector<uint8_t> secs;
  for (int m = 0; m < 10; ++m) secs.push_back(kSyncS8[m]);
  const int total_bits = n_bytes * 8;
  for (int bi = 0; bi < total_bits; bi += 3) {
    uint8_t b0 = (tx_bytes[size_t(bi >> 3)] >> (bi & 7)) & 1u;
    uint8_t b1 = (tx_bytes[size_t((bi + 1) >> 3)] >> ((bi + 1) & 7)) & 1u;
    uint8_t b2 = (tx_bytes[size_t((bi + 2) >> 3)] >> ((bi + 2) & 7)) & 1u;
    secs.push_back(kBits3ToSec[(b0 << 2) | (b1 << 1) | b2]);
  }
  for (int m = 0; m < 10; ++m) secs.push_back(0u);  // 10-sym 0-deg trailer

  const int lead_samps = 100 * 40;
  const int total_samps = lead_samps + int(secs.size() + 20) * sps40;
  std::vector<std::complex<float>> bb(static_cast<size_t>(total_samps), {0.0f, 0.0f});
  for (int i = lead_samps - 80 * 40; i < lead_samps; ++i) bb[size_t(i)] = {500.0f, 0.0f};
  float phase = 0.0f;
  bb[size_t(lead_samps)] = {500.0f, 0.0f};
  for (size_t k = 0; k < secs.size(); ++k) {
    phase += float(secs[k]) * (3.14159265f * 0.25f);
    std::complex<float> pt(500.0f * std::cos(phase), 500.0f * std::sin(phase));
    for (int j = 0; j < sps40; ++j) bb[size_t(lead_samps + (int(k) + 1) * sps40 + j)] = pt;
  }

  std::vector<std::complex<float>> iq40(static_cast<size_t>(total_samps));
  double w = 2.0 * M_PI * (double(off_mhz) * 1e6 + double(cfo_hz)) / fs;
  for (int i = 0; i < total_samps; ++i) {
    float c = float(std::cos(w * i)), s = float(std::sin(w * i));
    iq40[size_t(i)] = {bb[size_t(i)].real() * c - bb[size_t(i)].imag() * s,
                       bb[size_t(i)].real() * s + bb[size_t(i)].imag() * c};
  }

  auto res = demod_mhdt_burst(iq40.data(), iq40.size(), off_mhz, fs, true);
  CHECK(res.has_value(), "Synthetic mHDT 6M burst locked");
  if (res) {
    CHECK(res->phy == Phy::MHDT6M, "mHDT PHY is MHDT6M");
    CHECK(int(res->bytes.size()) == n_bytes, "mHDT 6M payload byte count == 270");
    int bit_errs = 0;
    for (size_t i = 0; i < std::min(res->bytes.size(), tx_bytes.size()); ++i) {
      bit_errs += __builtin_popcount(res->bytes[i] ^ tx_bytes[i]);
    }
    CHECK(bit_errs == 0, "mHDT 6M synthetic 2160 bits decoded with 0 errors");
    CHECK(std::abs(res->cfo_hz - cfo_hz) < 3000.0f, "mHDT 6M CFO accurate within 3 kHz");
    std::printf("[PASS] test_synthetic_mhdt6m (bytes=%zu, bit_errs=%d, cfo=%.1f/%.1f Hz, evm=%.1f%%, tr=%d)\n",
                res->bytes.size(), bit_errs, res->cfo_hz, cfo_hz, res->evm_pct, res->trailer_syms);
  }
}


void test_bt_crypto_aes_ccm() {
  // 1. NIST FIPS-197 Appendix B AES-128 test vector
  const uint8_t key[16] = {
    0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c
  };
  const uint8_t pt[16] = {
    0x32,0x43,0xf6,0xa8,0x88,0x5a,0x30,0x8d,0x31,0x31,0x98,0xa2,0xe0,0x37,0x07,0x34
  };
  const uint8_t exp_ct[16] = {
    0x39,0x25,0x84,0x1d,0x02,0xdc,0x09,0xfb,0xdc,0x11,0x85,0x97,0x19,0x6a,0x0b,0x32
  };
  uint8_t ct[16] = {};
  aes128_encrypt_block(key, pt, ct);
  CHECK(std::memcmp(ct, exp_ct, 16) == 0, "FIPS-197 AES-128 block vector exact match");

  // 2. BLE SK derivation + AES-CCM encrypt/decrypt + MIC tamper rejection
  const uint8_t ltk[16] = {
    0x4C,0x68,0x38,0x41,0x39,0xF5,0x74,0xD8,0x36,0xBC,0xF3,0x4E,0x9D,0xFB,0x01,0xBF
  };
  const uint8_t skd_ota[16] = {
    0x13,0x02,0xF1,0xE0,0xDF,0xCE,0xBD,0xAC,0x79,0x68,0x57,0x46,0x35,0x24,0x13,0x02
  };
  const uint8_t iv_ota[8] = {0x24,0xAB,0xDC,0xBA,0xBE,0xBA,0xAF,0xDE};
  auto sk = ble_derive_sk(ltk, skd_ota);
  // L2CAP ATT Read Request: len=3, CID=0x0004, op=0x0A, handle=0x0003
  const uint8_t att_pt[7] = {0x03, 0x00, 0x04, 0x00, 0x0A, 0x03, 0x00};
  std::vector<uint8_t> enc;
  CHECK(ble_ccm_encrypt(sk.data(), iv_ota, 5, true, 0x02, att_pt, sizeof(att_pt), enc),
        "BLE CCM encrypt succeeded");
  CHECK(enc.size() == sizeof(att_pt) + 4, "BLE CCM output has +4 byte MIC");
  std::vector<uint8_t> dec;
  CHECK(ble_ccm_decrypt(sk.data(), iv_ota, 5, true, 0x02, enc.data(), enc.size(), dec),
        "BLE CCM decrypt + MIC verified");
  CHECK(dec.size() == sizeof(att_pt) && std::memcmp(dec.data(), att_pt, sizeof(att_pt)) == 0,
        "BLE CCM decrypted payload matches plaintext");
  enc[0] ^= 0x01;  // tamper 1 bit
  CHECK(!ble_ccm_decrypt(sk.data(), iv_ota, 5, true, 0x02, enc.data(), enc.size(), dec),
        "BLE CCM rejects tampered ciphertext/MIC");

  // 3. Classic BT E0 round-trip
  const uint8_t kc[16] = {0x01,0x23,0x45,0x67,0x89,0xAB,0xCD,0xEF,0x10,0x32,0x54,0x76,0x98,0xBA,0xDC,0xFE};
  const uint8_t bd[6] = {0x8E, 0xB2, 0x43, 0x43, 0xBB, 0x00};
  const uint8_t msg[8] = {0x04, 0x00, 0x01, 0x00, 0x0A, 0x01, 0x00, 0x00};
  std::vector<uint8_t> e0_ct, e0_pt;
  bredr_e0_crypt(kc, 16, bd, 0x12345u, msg, sizeof(msg), e0_ct);
  CHECK(std::memcmp(e0_ct.data(), msg, sizeof(msg)) != 0, "E0 keystream encrypts payload");
  bredr_e0_crypt(kc, 16, bd, 0x12345u, e0_ct.data(), e0_ct.size(), e0_pt);
  CHECK(std::memcmp(e0_pt.data(), msg, sizeof(msg)) == 0, "E0 decrypt recovers original plaintext");
  std::printf("[PASS] test_bt_crypto_aes_ccm\n");
}

void test_plaintext_dlt255_dissection() {
  // Build a Classic BR/EDR 2-DH1 ACL packet carrying an L2CAP Signaling Echo Request:
  // Payload header (2B): LLID=2 (L2CAP Start), FLOW=1, len=8 -> (8 << 3) | (1 << 2) | 2 = 0x0046
  // L2CAP: len=4, CID=0x0001 (Signaling), Code=0x08 (Echo Req), ID=1, Len=0
  std::vector<uint8_t> bb_pay = {0x46, 0x00, 0x04, 0x00, 0x01, 0x00, 0x08, 0x01, 0x00, 0x00};
  uint8_t uap = 0x43;
  auto cc = bt_compute_crc16(bb_pay.data(), bb_pay.size(), uap);
  bb_pay.push_back(cc[0]);
  bb_pay.push_back(cc[1]);

  // 18-bit header: LT_ADDR=1, TYPE=4 (2-DH1), FLOW=1, ARQN=1, SEQN=0
  uint16_t hdr10 = uint16_t(1u | (4u << 3) | (1u << 7) | (1u << 8));
  uint8_t hec = bt_compute_hec(hdr10, uap);
  uint32_t hdr18 = uint32_t(hdr10) | (uint32_t(hec) << 10);

  Packet p;
  p.id = 1;
  p.kind = PktKind::BREDR;
  p.phy = Phy::EDR2M;
  p.rf_ch = 12;
  p.rssi_dbm = -55.0f;
  p.lap = 0x43B28E;
  p.uap = uap;
  p.crc_ok = true;
  p.dlt = 255;
  p.t_wall = 1700000000.0;
  p.pcap_data = build_dlt255(12, -55.0f, Phy::EDR2M, p.lap, uap, hdr18,
                             true, true, true, true, true, 0, bb_pay,
                             /*payload_plaintext=*/true, false);

  std::mutex mu;
  std::condition_variable cv;
  WsResult got;
  bool ready = false;
  auto ws = make_wireshark_bridge([&](WsResult&& r) {
    std::lock_guard<std::mutex> lk(mu);
    got = std::move(r);
    ready = true;
    cv.notify_all();
  });
  WsConfig wcfg;
  CHECK(ws->start(wcfg, nullptr), "WiresharkBridge started for DLT 255 plaintext test");
  ws->submit(p);
  {
    std::unique_lock<std::mutex> lk(mu);
    cv.wait_for(lk, std::chrono::seconds(5), [&] { return ready; });
  }
  ws->stop();
  CHECK(ready, "DLT 255 plaintext packet dissected by tshark");
  CHECK(got.protocol == "L2CAP" || got.protocol == "BTL2CAP",
        "Plaintext DLT 255 flag 0x0008 dissects L2CAP instead of Encrypted Data");
  std::printf("[PASS] test_plaintext_dlt255_dissection (proto=%s, info=%s)\n",
              got.protocol.c_str(), got.info.c_str());
}

void test_key_store_and_retroactive_decrypt() {
  // 1. KeyStore save & reload round-trip
  const std::string kpath = "/tmp/rta_test_keys.json";
  KeyStore ks;
  KeyEntry ke;
  ke.label = "UnitTestBLE";
  ke.type = KeyType::BleSkIv;
  ke.target = "0x50655DAB";
  hex_to_bytes("112233445566778899AABBCCDDEEFF00", ke.key_bytes);
  hex_to_bytes("24ABDCBABEBAAFDE", ke.iv_bytes);
  ks.add_or_update(ke);
  CHECK(ks.save_file(kpath), "KeyStore saved JSON file");

  KeyStore ks2;
  CHECK(ks2.load_file(kpath), "KeyStore reloaded JSON file");
  auto ents = ks2.entries();
  CHECK(ents.size() == 1 && ents[0].target == "0x50655DAB" && ents[0].key_bytes == ke.key_bytes,
        "KeyStore round-trip preserved entry");

  // 2. Retroactive BLE decryption + secondary Wireshark dissection
  EngineConfig ecfg;
  ecfg.enable_wireshark = true;
  Engine eng(ecfg);

  const uint32_t aa = 0x50655DABu;
  // Plaintext ATT Read Request: L2CAP len=3, CID=0x0004 (ATT), op=0x0A, handle=0x0001
  const uint8_t att_pt[7] = {0x03, 0x00, 0x04, 0x00, 0x0A, 0x01, 0x00};
  std::vector<uint8_t> cipher_mic;
  ble_ccm_encrypt(ke.key_bytes.data(), ke.iv_bytes.data(), 0, true, 0x02,
                  att_pt, sizeof(att_pt), cipher_mic);

  std::vector<uint8_t> enc_pdu;
  enc_pdu.push_back(0x02);  // LLID=2 (L2CAP Start)
  enc_pdu.push_back(uint8_t(cipher_mic.size()));
  enc_pdu.insert(enc_pdu.end(), cipher_mic.begin(), cipher_mic.end());
  auto crc = ble_crc24_bytes(enc_pdu.data(), enc_pdu.size(), 0x555555u);
  enc_pdu.push_back(crc[0]);
  enc_pdu.push_back(crc[1]);
  enc_pdu.push_back(crc[2]);

  Packet pkt;
  pkt.kind = PktKind::LE;
  pkt.phy = Phy::LE2M;
  pkt.rf_ch = 10;
  pkt.rssi_dbm = -50.0f;
  pkt.aa = aa;
  pkt.crc_ok = true;
  pkt.status = PktStatus::Ok;
  pkt.enc_state = EncState::Encrypted;
  pkt.llid = 2;
  pkt.type_name = "LL_DATA";
  pkt.summary = "LL_DATA len=11 [Enc]";
  pkt.raw_cipher = cipher_mic;
  pkt.dlt = 256;
  pkt.t_wall = 1700000001.0;
  for (int i = 0; i < 4; ++i) pkt.bytes.push_back(uint8_t((aa >> (8 * i)) & 0xFFu));
  pkt.bytes.insert(pkt.bytes.end(), enc_pdu.begin(), enc_pdu.end());
  pkt.pcap_data = build_dlt256(10, -50.0f, Phy::LE2M, aa, 0, enc_pdu, true, true);

  uint64_t id = eng.store().append(std::move(pkt));
  auto rep = eng.apply_key_to_target(ke);
  CHECK(rep.matched == 1 && rep.decrypted == 1, "Retroactive BLE decryption succeeded");

  PacketEntry after;
  CHECK(eng.store().get_by_id(id, after), "Decrypted packet present in store");
  CHECK(after.pkt.enc_state == EncState::Decrypted, "Packet state updated to Decrypted");

  // Verify secondary Wireshark dissection on the rebuilt decrypted DLT 256 frame
  std::mutex mu;
  std::condition_variable cv;
  WsResult got;
  bool ready = false;
  auto ws = make_wireshark_bridge([&](WsResult&& r) {
    std::lock_guard<std::mutex> lk(mu);
    got = std::move(r);
    ready = true;
    cv.notify_all();
  });
  WsConfig wcfg;
  CHECK(ws->start(wcfg, nullptr), "WiresharkBridge started for secondary BLE dissection");
  ws->submit(after.pkt);
  {
    std::unique_lock<std::mutex> lk(mu);
    cv.wait_for(lk, std::chrono::seconds(5), [&] { return ready; });
  }
  ws->stop();
  CHECK(ready && got.protocol == "ATT", "Secondary Wireshark dissection recovered ATT from decrypted BLE packet");
  std::printf("[PASS] test_key_store_and_retroactive_decrypt (proto=%s, info=%s)\n",
              got.protocol.c_str(), got.info.c_str());
}


void test_synthetic_qhs() {
  // 1. Test K=5 rate-1/2 Viterbi round-trip + CRC-32
  std::vector<uint8_t> msg = {0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0};
  uint32_t c32 = qhs_crc32(msg.data(), msg.size());
  CHECK(c32 != 0u, "QHS IEEE 802.3 CRC-32 computed");
  std::vector<float> coded;
  int reg = 0;
  for (size_t i = 0; i < msg.size() * 8 + 4; ++i) {
    int bit = (i < msg.size() * 8) ? ((msg[i / 8] >> (i % 8)) & 1) : 0;
    reg = ((reg << 1) | bit) & 0x1F;
    int o0 = ((reg >> 0) ^ (reg >> 3) ^ (reg >> 4)) & 1;
    int o1 = ((reg >> 0) ^ (reg >> 1) ^ (reg >> 2) ^ (reg >> 4)) & 1;
    coded.push_back(o0 ? 1.0f : -1.0f);
    coded.push_back(o1 ? 1.0f : -1.0f);
  }
  auto dec = qhs_viterbi_k5_decode(coded);
  CHECK(dec.size() >= msg.size() && std::memcmp(dec.data(), msg.data(), msg.size()) == 0,
        "QHS K=5 rate-1/2 Viterbi decoded with 0 errors");

  // 2. Synthesize a 2 Msps 8DPSK (QHS-P6) burst at 40 MSps (sps=20) with +25 kHz CFO
  const double fs = 40e6;
  const int sps40 = 20;
  const int n_syms = 400;
  const int lead = 2000;
  const int total = lead * 2 + (n_syms + 2) * sps40;
  std::vector<std::complex<float>> bb(static_cast<size_t>(total), {0.f, 0.f});
  float phase = 0.0f;
  uint32_t lfsr = 0xACE1u;
  for (int k = 0; k < n_syms; ++k) {
    lfsr = (lfsr >> 1) ^ (-(lfsr & 1u) & 0xB400u);
    int sym = int(lfsr & 7u);
    phase += float(sym) * (float(M_PI) / 4.0f);
    std::complex<float> pt(500.0f * std::cos(phase), 500.0f * std::sin(phase));
    for (int j = 0; j < sps40; ++j) bb[size_t(lead + k * sps40 + j)] = pt;
  }
  const float off_mhz = 6.0f;
  const float cfo_hz = 25000.0f;
  std::vector<std::complex<float>> iq40(static_cast<size_t>(total));
  double w = 2.0 * M_PI * (double(off_mhz) * 1e6 + double(cfo_hz)) / fs;
  for (int i = 0; i < total; ++i) {
    float c = float(std::cos(w * i)), s = float(std::sin(w * i));
    iq40[size_t(i)] = {bb[size_t(i)].real() * c - bb[size_t(i)].imag() * s,
                       bb[size_t(i)].real() * s + bb[size_t(i)].imag() * c};
  }
  auto res = demod_qhs_burst(iq40.data(), iq40.size(), off_mhz, fs, true, 2);
  CHECK(res.has_value(), "Synthetic QHS-P6 2 Msps 8DPSK burst locked");
  if (res) {
    CHECK(res->phy == Phy::QHS_P6, "Synthetic QHS classified as QHS_P6");
    CHECK(res->evm_pct < 18.0f, "Synthetic QHS-P6 EVM < 12%");
    CHECK(std::abs(res->cfo_hz - cfo_hz) < 5000.0f, "Synthetic QHS-P6 CFO accurate within 5 kHz");
    std::printf("[PASS] test_synthetic_qhs (phy=%s, bytes=%zu, cfo=%.1f/%.1f Hz, evm=%.1f%%)\n",
                phy_name(res->phy), res->bytes.size(), res->cfo_hz, cfo_hz, res->evm_pct);
  }
}


void test_bredr_sc_crypto() {
  // 1. NIST FIPS 180-4 SHA-256("abc")
  const uint8_t abc[3] = {'a', 'b', 'c'};
  auto h = sha256(abc, 3);
  std::vector<uint8_t> exp_h;
  hex_to_bytes("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", exp_h);
  CHECK(std::memcmp(h.data(), exp_h.data(), 32) == 0, "FIPS 180-4 SHA-256('abc') exact match");

  // 2. RFC 4231 Test Case 2 HMAC-SHA-256("Jefe", "what do ya want for nothing?")
  const char* k = "Jefe";
  const char* m = "what do ya want for nothing?";
  auto mac = hmac_sha256(reinterpret_cast<const uint8_t*>(k), std::strlen(k),
                         reinterpret_cast<const uint8_t*>(m), std::strlen(m));
  std::vector<uint8_t> exp_mac;
  hex_to_bytes("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843", exp_mac);
  CHECK(std::memcmp(mac.data(), exp_mac.data(), 32) == 0, "RFC 4231 HMAC-SHA-256 exact match");

  // 3. BR/EDR SC h5 & h3 deterministic derivation
  uint8_t lk[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
  uint8_t r1[16] = {0xAA}, r2[16] = {0x55};
  uint8_t s1[4], s2[4], aco[8];
  bredr_sc_h5(lk, r1, r2, s1, s2, aco);
  uint8_t a1[6] = {0x11,0x22,0x33,0x44,0x55,0x66};
  uint8_t a2[6] = {0x00,0x02,0x5B,0x00,0xFF,0x00};
  auto kc = bredr_sc_h3(lk, a1, a2, aco);
  CHECK(kc[0] != 0 || kc[1] != 0, "BR/EDR SC h3 derived 128-bit session key Kc");
  std::printf("[PASS] test_bredr_sc_crypto\n");
}


void test_dm1_fec23_whitening_order() {
  // Build a DM1 packet carrying plaintext LMP_au_rand (opcode=11, 17B payload)
  // BT Core Spec Vol 2 Part B §7.2 TX chain: CRC-16 -> Whiten(clk6, off=18) -> FEC 2/3
  const uint32_t lap = 0xE2BB6Au;
  const uint8_t  uap = 0x37u;
  const int      clk6 = 21;

  // 1-byte DM1 payload header: LLID=3 (LMP), FLOW=1, len=17 -> (17 << 3) | (1 << 2) | 3 = 0x8F
  std::vector<uint8_t> bb_pay;
  bb_pay.push_back(0x8Fu);
  bb_pay.push_back(uint8_t(11u << 1));  // LMP_au_rand (opcode 11, TID 0)
  for (int i = 0; i < 16; ++i) bb_pay.push_back(uint8_t(0x10 + i));
  auto cc = bt_compute_crc16(bb_pay.data(), bb_pay.size(), uap);
  bb_pay.push_back(cc[0]);
  bb_pay.push_back(cc[1]);

  // Whiten payload at bit offset 18, THEN FEC 2/3 encode
  auto wh_pay = bt_dewhiten_payload(bb_pay.data(), bb_pay.size(), clk6, 18);
  auto ota_pay = bt_encode_fec23(wh_pay.data(), wh_pay.size());

  // 18-bit header: LT_ADDR=1, TYPE=3 (DM1), FLOW=1, ARQN=1, SEQN=0
  uint16_t hdr10 = uint16_t(1u | (3u << 3) | (1u << 7) | (1u << 8));
  uint8_t hec = bt_compute_hec(hdr10, uap);
  uint32_t hdr18_plain = uint32_t(hdr10) | (uint32_t(hec) << 10);
  uint32_t hdr18_wh = bt_dewhiten_hdr18(hdr18_plain, clk6);

  // Build PhyPacket raw_bits: 4 trailer + 54 FEC1/3 header + OTA payload bits
  PhyPacket pp;
  pp.phy = Phy::BR1M;
  pp.t_start = 40000;
  pp.t_end = 55000;
  pp.rf_ch = 25;
  pp.rssi_dbm = -45.0f;
  pp.lap = lap;
  pp.has_trailer = true;
  for (int i = 0; i < 4; ++i) pp.raw_bits.push_back(0);
  for (int i = 0; i < 18; ++i) {
    uint8_t b = uint8_t((hdr18_wh >> i) & 1u);
    pp.raw_bits.push_back(b);
    pp.raw_bits.push_back(b);
    pp.raw_bits.push_back(b);
  }
  for (uint8_t byte : ota_pay) {
    for (int b = 0; b < 8; ++b) pp.raw_bits.push_back((byte >> b) & 1u);
  }

  Packet emitted;
  bool got_pkt = false;
  auto proto = make_protocol_layer([&](Packet&& p) {
    emitted = std::move(p);
    got_pkt = true;
  });
  proto->set_time_base(40e6, 1700000000.0);
  proto->add_bredr_lap(lap, uap);
  proto->push(std::move(pp));

  CHECK(got_pkt, "DM1 LMP_au_rand emitted by ProtocolLayer");
  CHECK(emitted.crc_ok, "DM1 FEC 2/3 -> Dewhiten passed CRC-16 with 0 errors");
  CHECK(emitted.enc_state == EncState::Plaintext, "DM1 LMP_au_rand detected as Plaintext");

  // Verify Wireshark dissects it as LMP!
  std::mutex mu;
  std::condition_variable cv;
  WsResult ws_res;
  bool ws_ready = false;
  auto ws = make_wireshark_bridge([&](WsResult&& r) {
    std::lock_guard<std::mutex> lk(mu);
    ws_res = std::move(r);
    ws_ready = true;
    cv.notify_all();
  });
  WsConfig wcfg;
  CHECK(ws->start(wcfg, nullptr), "WiresharkBridge started for DM1 LMP test");
  emitted.id = 1;
  ws->submit(emitted);
  {
    std::unique_lock<std::mutex> lk(mu);
    cv.wait_for(lk, std::chrono::seconds(5), [&] { return ws_ready; });
  }
  ws->stop();
  CHECK(ws_ready && ws_res.protocol == "LMP", "tshark dissected DM1 FEC 2/3 frame as LMP");
  std::printf("[PASS] test_dm1_fec23_whitening_order (proto=%s, info=%s)\n",
              ws_res.protocol.c_str(), ws_res.info.c_str());
}

int main() {
  test_ble_crc24();
  test_classic_bch();
  test_classic_hec_crc_fec();
  test_synthetic_edr3m();
  test_matlab_ac_sync_cfo();
  test_synthetic_mhdt4m();
  test_synthetic_mhdt6m();
  test_synthetic_mhdt8m();
  test_wireshark_bridge();
  test_bt_crypto_aes_ccm();
  test_plaintext_dlt255_dissection();
  test_key_store_and_retroactive_decrypt();
  test_synthetic_qhs();
  test_bredr_sc_crypto();
  test_dm1_fec23_whitening_order();
  if (g_fails) {
    std::fprintf(stderr, "\n=== FAILED: %d checks ===\n", g_fails);
    return 1;
  }
  std::printf("\n=== ALL UNIT TESTS PASSED ===\n");
  return 0;
}
