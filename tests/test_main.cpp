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
#include <fstream>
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
  std::vector<uint8_t> pdu = {0x40, 0x0C, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11,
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
  std::vector<uint8_t> pdu = {0x40, 0x0C, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11,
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
  // Synthesize full baseband IQ bursts for ALL 5 QHS modes (P2, P3, P4, P5, P6)
  // matching exact 20-sym preamble + 64-sym sync + 6-sym trailer (171717) + 8-sym Mode Header
  // + coherent (P2/P3) / differential (P4/P5/P6) payload + K=5 FEC + whitening + IEEE 802.3 CRC-32.
  const double fs = 40e6;
  const int sps40 = 20;  // 2.000 Msps @ 40 MSps
  const float off_mhz = 6.0f;
  const float cfo_hz = 25000.0f;

  auto bt_whiten = [](uint8_t init7, std::vector<uint8_t>& bits) {
    if (init7 == 0) return;
    uint8_t st = init7 & 0x7Fu;
    for (size_t i = 0; i < bits.size(); ++i) {
      uint8_t b = (st >> 6) & 1u;
      bits[i] ^= b;
      st = static_cast<uint8_t>(((st << 1) & 0x7Fu) | b);
      if (b) st ^= (1u << 4);
    }
  };

  // Gray maps matching ak.cs / al.cs (MSB-first per symbol)
  static const double kQ4Ang[4] = {0.0, M_PI * 0.5, -M_PI * 0.5, M_PI};
  static const double kQ8Ang[8] = {0.0, M_PI * 0.25, M_PI * 0.75, M_PI * 0.5,
                                   -M_PI * 0.25, -M_PI * 0.5, M_PI, -M_PI * 0.75};

  auto build_qhs_iq = [&](Phy mode, const std::vector<uint8_t>& payload,
                          uint8_t wh_init7, uint32_t preload, bool flip_one_bit) {
    // 1. Build 24-bit QHS Header + payload + 32-bit IEEE 802.3 CRC-32
    std::vector<uint8_t> bits;
    // Header: LINK=3 (1,1), NESN=0, SN=1, MD=0, rsv=000
    bits.insert(bits.end(), {1, 1, 0, 1, 0, 0, 0, 0});
    uint16_t dlen = uint16_t(payload.size());
    for (int b = 0; b < 10; ++b) bits.push_back(uint8_t((dlen >> b) & 1u));
    bits.insert(bits.end(), {1, 0, 0, 0, 0, 0});  // 6-bit tail
    for (uint8_t byte : payload) {
      for (int b = 0; b < 8; ++b) bits.push_back(uint8_t((byte >> b) & 1u));
    }
    uint32_t crc = qhs_crc32_bits(bits.data(), bits.size(), preload);
    for (int b = 31; b >= 0; --b) bits.push_back(uint8_t((crc >> b) & 1u));
    if (flip_one_bit) bits[30] ^= 1u;

    // 2. Apply BT 7-bit whitening (if wh_init7 != 0)
    bt_whiten(wh_init7, bits);

    // 3. Tail bits + FEC encoding
    std::vector<uint8_t> coded;
    if (mode == Phy::QHS_P2 || mode == Phy::QHS_P3) {
      int tail = 4;
      int mod = (mode == Phy::QHS_P2) ? 1 : 3;
      int rem = int((bits.size() + tail) % size_t(mod));
      int pad = (rem == 0) ? 0 : (mod - rem);
      bits.insert(bits.end(), size_t(tail + pad), 0u);
      uint8_t sr[4] = {0, 0, 0, 0};
      for (size_t i = 0; i < bits.size(); ++i) {
        uint8_t in = bits[i];
        uint8_t g0 = sr[2] ^ sr[3] ^ in;
        uint8_t g1 = sr[0] ^ sr[1] ^ sr[3] ^ in;
        sr[3] = sr[2]; sr[2] = sr[1]; sr[1] = sr[0]; sr[0] = in;
        if (mode == Phy::QHS_P2 || (i % 3) != 1) {
          coded.push_back(g0);
          coded.push_back(g1);
        }
      }
    } else if (mode == Phy::QHS_P5) {
      int rem = int((bits.size() + 4) % 5);
      int pad = (rem == 0) ? 0 : (5 - rem);
      bits.insert(bits.end(), size_t(4 + pad), 0u);
      uint8_t sr[4] = {0, 0, 0, 0};
      for (size_t i = 0; i < bits.size(); ++i) {
        uint8_t in = bits[i];
        uint8_t g0 = sr[1] ^ sr[3] ^ in;
        uint8_t g1 = sr[0] ^ sr[2] ^ sr[3] ^ in;
        uint8_t g2 = sr[0] ^ sr[1] ^ sr[2] ^ sr[3] ^ in;
        sr[3] = sr[2]; sr[2] = sr[1]; sr[1] = sr[0]; sr[0] = in;
        if ((i % 5) == 0 || (i % 5) == 2) {
          coded.push_back(g0); coded.push_back(g1); coded.push_back(g2);
        }
      }
    } else {
      coded = bits;
    }
    int bps = (mode == Phy::QHS_P2 || mode == Phy::QHS_P4) ? 2 : 3;
    while (coded.size() % size_t(bps) != 0) coded.push_back(0u);

    // 4. Modulate symbols: 20 preamble (+45) + 64 sync (pi/4-DQPSK) + 6 trailer (171717) + 8 Mode Header + payload
    std::vector<std::complex<float>> syms;
    double ph = 0.0;
    auto push_rot = [&](double dph) {
      ph += dph;
      syms.emplace_back(float(500.0 * std::cos(ph)), float(500.0 * std::sin(ph)));
    };
    syms.emplace_back(500.0f, 0.0f);  // initial reference symbol
    for (int i = 0; i < 20; ++i) push_rot(M_PI * 0.25);  // 20-sym preamble
    uint32_t lfsr = 0x13579BDFu;
    for (int i = 0; i < 64; ++i) {  // 64-sym pi/4-DQPSK sync word
      lfsr = (lfsr >> 1) ^ (-(lfsr & 1u) & 0xD0000001u);
      push_rot(kQ4Ang[lfsr & 3u] + M_PI * 0.25);
    }
    for (int i = 0; i < 3; ++i) { push_rot(M_PI * 0.25); push_rot(-M_PI * 0.25); }  // 171717 trailer
    // 8-sym Mode Header: [m0, 0, 0, 0, m1, 0, 0, 0]
    double m0_ang = M_PI * 0.75, m1_ang = M_PI * 0.25;  // default P3
    if (mode == Phy::QHS_P2)      { m0_ang = -M_PI * 0.25; m1_ang =  M_PI * 0.25; }
    else if (mode == Phy::QHS_P3) { m0_ang =  M_PI * 0.75; m1_ang =  M_PI * 0.25; }
    else if (mode == Phy::QHS_P4) { m0_ang =  M_PI * 0.75; m1_ang = -M_PI * 0.25; }
    else if (mode == Phy::QHS_P5) { m0_ang =  M_PI * 0.75; m1_ang =  M_PI * 0.75; }
    else if (mode == Phy::QHS_P6) { m0_ang =  M_PI * 0.75; m1_ang = -M_PI * 0.75; }
    push_rot(m0_ang); push_rot(0.0); push_rot(0.0); push_rot(0.0);
    push_rot(m1_ang); push_rot(0.0); push_rot(0.0); push_rot(0.0);
    double ref_ph = ph;  // reference phase for coherent P2/P3!

    size_t n_psym = coded.size() / size_t(bps);
    for (size_t k = 0; k < n_psym; ++k) {
      int v = 0;
      for (int b = 0; b < bps; ++b) v = (v << 1) | int(coded[k * size_t(bps) + size_t(b)]);
      if (mode == Phy::QHS_P2) {
        double p = ref_ph + kQ4Ang[v] + double((k + 1) & 1u) * (M_PI * 0.25);
        syms.emplace_back(float(500.0 * std::cos(p)), float(500.0 * std::sin(p)));
      } else if (mode == Phy::QHS_P3) {
        double p = ref_ph + kQ8Ang[v];
        syms.emplace_back(float(500.0 * std::cos(p)), float(500.0 * std::sin(p)));
      } else if (mode == Phy::QHS_P4) {
        push_rot(kQ4Ang[v] + M_PI * 0.25);
      } else {
        push_rot(kQ8Ang[v]);
      }
    }

    int lead = 400, tail_z = 400;
    int total = lead + int(syms.size()) * sps40 + tail_z;
    std::vector<std::complex<float>> iq40(size_t(total), {0.0f, 0.0f});
    double w = 2.0 * M_PI * (double(off_mhz) * 1e6 + double(cfo_hz)) / fs;
    for (size_t k = 0; k < syms.size(); ++k) {
      for (int j = 0; j < sps40; ++j) {
        int idx = lead + int(k) * sps40 + j;
        float c = float(std::cos(w * idx)), s = float(std::sin(w * idx));
        iq40[size_t(idx)] = {syms[k].real() * c - syms[k].imag() * s,
                             syms[k].real() * s + syms[k].imag() * c};
      }
    }
    return iq40;
  };

  struct Case { Phy mode; uint8_t wh; uint32_t preload; size_t plen; };
  std::vector<Case> cases = {
    {Phy::QHS_P2, 0x00, 0x00555555u, 0},
    {Phy::QHS_P2, 0x5Eu, 0x00FF0000u ^ 0x445566u, 16},
    {Phy::QHS_P3, 0x00, 0x00555555u, 24},
    {Phy::QHS_P4, 0x63u, 0x00FF0000u ^ 0x445566u, 48},
    {Phy::QHS_P5, 0x00, 0x00555555u, 32},
    {Phy::QHS_P6, 0x75u, 0x00FF0000u ^ 0x445566u, 64},
  };
  std::vector<uint32_t> preloads = {0x00FF0000u ^ 0x445566u};

  for (const auto& tc : cases) {
    std::vector<uint8_t> pay(tc.plen);
    for (size_t i = 0; i < tc.plen; ++i) pay[i] = uint8_t((i * 37 + 11) & 0xFF);

    auto iq_ok = build_qhs_iq(tc.mode, pay, tc.wh, tc.preload, false);
    auto res = demod_qhs_burst(iq_ok.data(), iq_ok.size(), off_mhz, fs, true, 2, preloads);
    CHECK(res.has_value(), "Synthetic QHS burst locked");
    if (res) {
      CHECK(res->phy == tc.mode, "QHS auto-detected exact mode");
      CHECK(res->sync_ok && res->crc_ok, "QHS sync_ok & IEEE 802.3 CRC-32 passed");
      CHECK(res->payload_len == int(tc.plen), "QHS parsed exact DataLength");
      CHECK(res->bytes.size() == 3 + tc.plen, "QHS recovered header + payload bytes");
      if (tc.plen > 0 && res->bytes.size() == 3 + tc.plen) {
        CHECK(std::memcmp(res->bytes.data() + 3, pay.data(), tc.plen) == 0, "QHS payload exact match");
      }
      CHECK(std::abs(res->cfo_hz - cfo_hz) < 5000.0f, "QHS CFO accurate within 5 kHz");
    }

    // 1-bit flipped burst must fail CRC-32!
    if (tc.plen >= 16) {
      auto iq_bad = build_qhs_iq(tc.mode, pay, tc.wh, tc.preload, true);
      auto res_bad = demod_qhs_burst(iq_bad.data(), iq_bad.size(), off_mhz, fs, false, 2, preloads);
      CHECK(res_bad.has_value() && !res_bad->crc_ok, "QHS 1-bit error rejected by CRC-32");
    }
  }
  std::printf("[PASS] test_synthetic_qhs (all 5 modes P2/P3/P4/P5/P6 auto-detected + CRC-32 verified)\n");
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
  uint8_t a2[6] = {0xAA,0xBB,0xCC,0xDD,0xEE,0xFF};
  auto kc = bredr_sc_h3(lk, a1, a2, aco);
  CHECK(kc[0] != 0 || kc[1] != 0, "BR/EDR SC h3 derived 128-bit session key Kc");
  std::printf("[PASS] test_bredr_sc_crypto\n");
}


void test_dm1_fec23_whitening_order() {
  // Build a DM1 packet carrying plaintext LMP_au_rand (opcode=11, 17B payload)
  // BT Core Spec Vol 2 Part B §7.2 TX chain: CRC-16 -> Whiten(clk6, off=18) -> FEC 2/3
  const uint32_t lap = 0x445566u;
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


void test_bredr_sc_h4_h5_h3_and_ccm() {
  // Synthetic BR/EDR Secure Connections key derivation (h4 "btdk" -> h5 -> h3 "btak") + Vol 2 Part H §9.1 AES-CCM
  const uint8_t lk_be[16] = {0x01,0x23,0x45,0x67,0x89,0xAB,0xCD,0xEF,0xFE,0xDC,0xBA,0x98,0x76,0x54,0x32,0x10};
  const uint8_t ac_be[6]  = {0x11,0x22,0x33,0x44,0x55,0x66};
  const uint8_t ap_be[6]  = {0xAA,0xBB,0xCC,0xDD,0xEE,0xFF};
  const uint8_t rc_ota[16]= {0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19,0x1A,0x1B,0x1C,0x1D,0x1E,0x1F};
  const uint8_t rp_ota[16]= {0x20,0x21,0x22,0x23,0x24,0x25,0x26,0x27,0x28,0x29,0x2A,0x2B,0x2C,0x2D,0x2E,0x2F};

  uint8_t sc_ota[4], sp_ota[4], aco_be[8], iv_le[8], kc_be[16];
  bredr_sc_derive_kc(lk_be, ac_be, ap_be, rc_ota, rp_ota, sc_ota, sp_ota, aco_be, iv_le, kc_be);
  for (int i = 0; i < 8; ++i) {
    CHECK(iv_le[i] == aco_be[7 - i], "IV_le is byte-reversed ACO");
  }

  // Round-trip encrypt & decrypt for DM1 (LMP, dir=0) and 2-DH1 (L2CAP, dir=1)
  const uint8_t lmp_pt[4] = {0x07, 0x11, 0x00, 0x01};
  std::vector<uint8_t> ct, dec;
  CHECK(bredr_ccm_encrypt(kc_be, iv_le, 0, false, 1, 3, 3, lmp_pt, sizeof(lmp_pt), ct), "BR/EDR CCM encrypt DM1");
  CHECK(ct.size() == sizeof(lmp_pt) + 4, "BR/EDR CCM output includes 4B MIC");
  CHECK(bredr_ccm_decrypt(kc_be, iv_le, 0, false, 1, 3, 3, ct.data(), ct.size(), dec), "BR/EDR CCM decrypt DM1");
  CHECK(dec.size() == sizeof(lmp_pt) && std::memcmp(dec.data(), lmp_pt, sizeof(lmp_pt)) == 0, "DM1 plaintext exact match");
  CHECK(!bredr_ccm_decrypt(kc_be, iv_le, 1, false, 1, 3, 3, ct.data(), ct.size(), dec), "Wrong counter rejected");
  CHECK(!bredr_ccm_decrypt(kc_be, iv_le, 0, true, 1, 3, 3, ct.data(), ct.size(), dec), "Wrong direction rejected");
  CHECK(!bredr_ccm_decrypt(kc_be, iv_le, 0, false, 1, 4, 3, ct.data(), ct.size(), dec), "Wrong ptype in B1 rejected");
  ct[ct.size() - 1] ^= 0x01;
  CHECK(!bredr_ccm_decrypt(kc_be, iv_le, 0, false, 1, 3, 3, ct.data(), ct.size(), dec), "Tampered MIC rejected");

  const uint8_t l2_pt[12] = {0x08,0x00,0x01,0x00, 0x02,0x04,0x04,0x00, 0x03,0x00,0x02,0x01};
  CHECK(bredr_ccm_encrypt(kc_be, iv_le, 9, true, 1, 4, 2, l2_pt, sizeof(l2_pt), ct), "BR/EDR CCM encrypt 2-DH1");
  CHECK(bredr_ccm_decrypt(kc_be, iv_le, 9, true, 1, 4, 2, ct.data(), ct.size(), dec), "BR/EDR CCM decrypt 2-DH1");
  CHECK(dec.size() == sizeof(l2_pt) && std::memcmp(dec.data(), l2_pt, sizeof(l2_pt)) == 0, "2-DH1 plaintext exact match");
  std::printf("[PASS] test_bredr_sc_h4_h5_h3_and_ccm\n");
}

void test_classic_aes_ccm_4b_mic_crc() {
  // Synthetic BR/EDR DM1 packet with 4-byte AES-CCM MIC + CRC-16 over (hdr + ciphertext + 4B MIC)
  const uint32_t lap = 0x445566u;
  const uint8_t  uap = 0x33u;
  const int      clk6 = 17;
  const uint8_t  kc[16] = {0x10,0x20,0x30,0x40,0x50,0x60,0x70,0x80,0x90,0xA0,0xB0,0xC0,0xD0,0xE0,0xF0,0x01};
  const uint8_t  iv[8]  = {0xA1,0xB2,0xC3,0xD4,0xE5,0xF6,0x07,0x18};
  const uint8_t  pt[8]  = {0x04,0x00,0x01,0x00, 0x0A,0x01,0x00,0x00};

  std::vector<uint8_t> ct_mic;
  CHECK(bredr_ccm_encrypt(kc, iv, 3, true, 1, 3, 2, pt, sizeof(pt), ct_mic), "encrypt synthetic DM1");
  CHECK(ct_mic.size() == 12, "8B ciphertext + 4B MIC");

  // 1-byte DM1 payload header: LLID=2 (L2CAP Start), FLOW=1, LENGTH=8 (excludes 4B MIC!)
  std::vector<uint8_t> bb_pay;
  bb_pay.push_back(static_cast<uint8_t>((8u << 3) | (1u << 2) | 2u));
  bb_pay.insert(bb_pay.end(), ct_mic.begin(), ct_mic.end());
  auto cc = bt_compute_crc16(bb_pay.data(), bb_pay.size(), uap);
  bb_pay.push_back(cc[0]);
  bb_pay.push_back(cc[1]);

  auto wh_pay = bt_dewhiten_payload(bb_pay.data(), bb_pay.size(), clk6, 18);
  auto ota_pay = bt_encode_fec23(wh_pay.data(), wh_pay.size());

  uint16_t hdr10 = uint16_t(1u | (3u << 3) | (1u << 7) | (1u << 8));
  uint8_t hec = bt_compute_hec(hdr10, uap);
  uint32_t hdr18_wh = bt_dewhiten_hdr18(uint32_t(hdr10) | (uint32_t(hec) << 10), clk6);

  PhyPacket pp;
  pp.phy = Phy::BR1M;
  pp.t_start = 40000;
  pp.t_end = 55000;
  pp.rf_ch = 12;
  pp.rssi_dbm = -45.0f;
  pp.lap = lap;
  pp.has_trailer = true;
  for (int i = 0; i < 4; ++i) pp.raw_bits.push_back(0);
  for (int i = 0; i < 18; ++i) {
    uint8_t b = uint8_t((hdr18_wh >> i) & 1u);
    pp.raw_bits.push_back(b); pp.raw_bits.push_back(b); pp.raw_bits.push_back(b);
  }
  for (uint8_t byte : ota_pay) {
    for (int b = 0; b < 8; ++b) pp.raw_bits.push_back((byte >> b) & 1u);
  }

  Packet emitted;
  bool got = false;
  auto proto = make_protocol_layer([&](Packet&& p) { emitted = std::move(p); got = true; });
  proto->set_time_base(40e6, 1700000000.0);
  proto->add_bredr_lap(lap, uap);
  proto->push(std::move(pp));

  CHECK(got, "AES-CCM DM1 emitted by ProtocolLayer");
  CHECK(emitted.crc_ok, "AES-CCM DM1 CRC-16 passed over hdr + ciphertext + 4B MIC");
  CHECK(emitted.enc_state == EncState::Encrypted, "AES-CCM DM1 auto-detected as Encrypted");
  CHECK(emitted.raw_cipher.size() == 12, "AES-CCM DM1 preserved full 8B ciphertext + 4B MIC");

  std::vector<uint8_t> dec;
  CHECK(bredr_ccm_decrypt(kc, iv, 3, true, 1, 3, 2, emitted.raw_cipher.data(), emitted.raw_cipher.size(), dec),
        "Decrypted preserved raw_cipher with full 4B MIC");
  CHECK(dec.size() == 8 && std::memcmp(dec.data(), pt, 8) == 0, "Decrypted payload exact match");
  std::printf("[PASS] test_classic_aes_ccm_4b_mic_crc\n");
}


void test_bredr_legacy_e0_crypto() {
  // Official Bluetooth Core Spec Vol 2 Part G 搂10.1 (4 tests of E1)
  struct E1Vec { const char* k; const char* r; const char* bd; const char* sres; const char* aco; };
  const E1Vec e1_vecs[4] = {
    {"00000000000000000000000000000000", "00000000000000000000000000000000", "000000000000", "056c0fe6", "48afcdd4bd40fef76693b113"},
    {"159dd9f43fc3d328efba0cd8a861fa57", "bc3f30689647c8d7c5a03ca80a91eceb", "7ca89b233c2d", "8d5205c5", "3ed75df4abd9af638d144e94"},
    {"45298d06e46bac21421ddfbed94c032b", "0891caee063f5da1809577ff94ccdcfb", "c62f19f6ce98", "00507e5f", "2a5f19fbf60907e69f39ca9f"},
    {"35949a914225fabad91995d226de1d92", "0ecd61782b4128480c05dc45542b1b8c", "f428f0e624b3", "80e5629c", "a6fe4dcde3924611d3cc6ba1"},
  };
  for (int i = 0; i < 4; ++i) {
    std::vector<uint8_t> k, r, bd, es, ea;
    hex_to_bytes(e1_vecs[i].k, k);
    hex_to_bytes(e1_vecs[i].r, r);
    hex_to_bytes(e1_vecs[i].bd, bd);
    hex_to_bytes(e1_vecs[i].sres, es);
    hex_to_bytes(e1_vecs[i].aco, ea);
    uint8_t sres[4], aco[12];
    bredr_e1(k.data(), r.data(), bd.data(), sres, aco);
    CHECK(std::memcmp(sres, es.data(), 4) == 0, "Core Spec E1 SRES vector match");
    CHECK(std::memcmp(aco, ea.data(), 12) == 0, "Core Spec E1 ACO vector match");
  }

  // Official Bluetooth Core Spec Vol 2 Part G 搂10.5 (4 tests of E3)
  struct E3Vec { const char* k; const char* r; const char* aco; const char* kc; };
  const E3Vec e3_vecs[4] = {
    {"00000000000000000000000000000000", "00000000000000000000000000000000", "48afcdd4bd40fef76693b113", "cc802aecc7312285912e90af6a1e1154"},
    {"34e86915d20c485090a6977931f96df5", "950e604e655ea3800fe3eb4a28918087", "68f4f472b5586ac5850f5f74", "c1beafea6e747e304cf0bd7734b0a9e2"},
    {"35cf77b333c294671d426fa79993a133", "6a8ebcf5e6e471505be68d5eb8a3200c", "658d791a9554b77c0b2f7b9f", "a3032b4df1cceba8adc1a04427224299"},
    {"b9f90c53206792b1826838b435b87d4d", "5ecd6d75db322c75b6afbd799cb18668", "63f701c7013238bbf88714ee", "ea520cfc546b00eb7c3a6cea3ecb39ed"},
  };
  for (int i = 0; i < 4; ++i) {
    std::vector<uint8_t> k, r, aco, ekc;
    hex_to_bytes(e3_vecs[i].k, k);
    hex_to_bytes(e3_vecs[i].r, r);
    hex_to_bytes(e3_vecs[i].aco, aco);
    hex_to_bytes(e3_vecs[i].kc, ekc);
    uint8_t kc[16];
    bredr_e3(k.data(), r.data(), aco.data(), kc);
    CHECK(std::memcmp(kc, ekc.data(), 16) == 0, "Core Spec E3 Kc vector match");
  }

  // Kc -> Kc' (L=16 identity, L=7 reduced)
  uint8_t kc_in[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
  uint8_t kcp16[16], kcp7[16];
  bredr_kc_to_kc_prime(kc_in, 16, kcp16);
  CHECK(std::memcmp(kc_in, kcp16, 16) == 0, "Kc->Kc' L=16 identity");
  bredr_kc_to_kc_prime(kc_in, 7, kcp7);
  CHECK(std::memcmp(kc_in, kcp7, 16) != 0, "Kc->Kc' L=7 reduced");

  // E0 encrypt/decrypt round-trip including 2-byte encrypted CRC-16
  uint8_t bd_le[6] = {0x2c, 0x7f, 0x94, 0x56, 0x0f, 0x1b};
  uint32_t clk26 = 0x02001a5fu;
  uint8_t pay_hdr = uint8_t(0x02u | (8u << 3));
  const uint8_t pt[8] = {0x04, 0x00, 0x40, 0x00, 'T', 'E', 'S', 'T'};
  std::vector<uint8_t> bb = {pay_hdr};
  bb.insert(bb.end(), pt, pt + 8);
  auto crc = bt_compute_crc16(bb.data(), bb.size(), bd_le[3]);
  std::vector<uint8_t> pt_and_crc(pt, pt + 8);
  pt_and_crc.push_back(crc[0]);
  pt_and_crc.push_back(crc[1]);

  std::vector<uint8_t> enc, dec;
  bredr_e0_crypt(kcp16, 16, bd_le, clk26, pt_and_crc.data(), pt_and_crc.size(), enc);
  CHECK(enc != pt_and_crc, "E0 ciphertext differs from plaintext");
  bredr_e0_crypt(kcp16, 16, bd_le, clk26, enc.data(), enc.size(), dec);
  CHECK(dec == pt_and_crc, "E0 decrypt recovers plaintext + encrypted CRC-16");
  std::printf("[PASS] test_bredr_legacy_e0_crypto (4x E1 + 4x E3 Core Spec vectors + Kc' + E0)\n");
}

void test_ble_legacy_stk() {
  // Core Spec Vol 3 Part H 搂D.1 s1 test vector (TK=0)
  // r1 (Srand BE) = 0x000F0E0D0C0B0A091122334455667788
  // r2 (Mrand BE) = 0x010203040506070899AABBCCDDEEFF00
  // Expected s1(0, r1, r2) = 0x9A1FE1F0E8B0F49B5B4216AE796DA062
  uint8_t tk0[16] = {};
  std::vector<uint8_t> r1_be, r2_be, exp_stk;
  hex_to_bytes("000F0E0D0C0B0A091122334455667788", r1_be);
  hex_to_bytes("010203040506070899AABBCCDDEEFF00", r2_be);
  hex_to_bytes("9A1FE1F0E8B0F49B5B4216AE796DA062", exp_stk);
  uint8_t r1_ota[16], r2_ota[16];
  for (int i = 0; i < 16; ++i) {
    r1_ota[i] = r1_be[size_t(15 - i)];
    r2_ota[i] = r2_be[size_t(15 - i)];
  }
  auto stk = ble_legacy_derive_stk(tk0, r1_ota, r2_ota);
  CHECK(std::memcmp(stk.data(), exp_stk.data(), 16) == 0, "Core Spec BLE Legacy s1 (STK) vector match");
  std::printf("[PASS] test_ble_legacy_stk\n");
}

void test_btstack_tlv_import() {
  const std::string tlv_path = "/tmp/test_tlv_11-22-33-44-55-66.tlv";
  std::vector<uint8_t> bin;
  const char hdr[8] = {'B','T','s','t','a','c','k', 0x01};
  bin.insert(bin.end(), hdr, hdr + 8);
  auto put_be32 = [&](uint32_t v) {
    bin.push_back(uint8_t((v >> 24) & 0xFF));
    bin.push_back(uint8_t((v >> 16) & 0xFF));
    bin.push_back(uint8_t((v >> 8) & 0xFF));
    bin.push_back(uint8_t(v & 0xFF));
  };
  // BTL0: Classic Link Key
  uint8_t btl0[32] = {};
  btl0[0] = 1;
  uint8_t peer_mac[6] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};
  std::memcpy(btl0 + 4, peer_mac, 6);
  for (int i = 0; i < 16; ++i) btl0[10 + i] = uint8_t(0x10 + i);
  btl0[28] = 7;
  put_be32(0x42544C00u); put_be32(32); bin.insert(bin.end(), btl0, btl0 + 32);
  // BTL1: added then deleted (len=0 tombstone)
  put_be32(0x42544C01u); put_be32(32); bin.insert(bin.end(), btl0, btl0 + 32);
  put_be32(0x42544C01u); put_be32(0);
  // BTD0: BLE LTK
  uint8_t btd0[60] = {};
  btd0[0] = 1;
  std::memcpy(btd0 + 8, peer_mac, 6);
  for (int i = 0; i < 16; ++i) btd0[30 + i] = uint8_t(0xA0 + i);
  btd0[56] = 16;  // key_size
  btd0[59] = 1;   // secure_connection
  put_be32(0x42544400u); put_be32(60); bin.insert(bin.end(), btd0, btd0 + 60);

  {
    std::ofstream ofs(tlv_path, std::ios::binary | std::ios::trunc);
    ofs.write(reinterpret_cast<const char*>(bin.data()), std::streamsize(bin.size()));
  }
  KeyStore ks;
  std::string summary;
  int n = ks.import_btstack_tlv(tlv_path, &summary);
  std::remove(tlv_path.c_str());
  CHECK(n == 2, "Imported 2 active keys (1 Classic LK + 1 BLE LTK, tombstone ignored)");
  auto ents = ks.entries();
  CHECK(ents.size() == 2, "KeyStore has 2 entries");
  bool got_cl = false, got_le = false;
  for (const auto& e : ents) {
    CHECK(e.bd_addr.size() == 6 && e.bd_addr[0] == 0x11 && e.bd_addr[5] == 0x66,
          "Parsed local BD_ADDR from TLV filename");
    if (e.type == KeyType::BredrLinkKey && e.target == "AA:BB:CC:DD:EE:FF" && e.key_bytes[0] == 0x10) got_cl = true;
    if (e.type == KeyType::BleLtk && e.target == "AA:BB:CC:DD:EE:FF" && e.key_bytes[0] == 0xA0) got_le = true;
  }
  CHECK(got_cl && got_le, "Both Classic LK and BLE LTK extracted accurately");
  std::printf("[PASS] test_btstack_tlv_import (%s)\n", summary.c_str());
}


void test_e0_full_payload_header_decrypt() {
  // End-to-end Core Spec Vol 2 Part B 搂6.6 E0 test:
  // Encrypts [Payload Header (2B) || Payload Body (8B L2CAP) || CRC-16 (2B)] starting at byte 0!
  uint8_t lk[16] = {0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xAA,0xBB,0xCC,0xDD,0xEE,0xFF,0x01};
  uint8_t master_bd_le[6] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
  uint8_t uap = master_bd_le[3];
  uint8_t au_rand[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
  uint8_t en_rand[16] = {16,15,14,13,12,11,10,9,8,7,6,5,4,3,2,1};
  uint8_t sres[4], aco[12], kc[16], kcp[16];
  bredr_e1(lk, au_rand, master_bd_le, sres, aco);
  bredr_e3(lk, en_rand, aco, kc);
  bredr_kc_to_kc_prime(kc, 16, kcp);

  // Plaintext 2-DH1: 2B payload header (LLID=2, plen=8) + 8B L2CAP + 2B CRC-16
  uint8_t plain_bb[12] = {uint8_t(0x02u | (8u << 3)), 0x00,
                          0x04, 0x00, 0x01, 0x00, 0xAA, 0xBB, 0xCC, 0xDD, 0, 0};
  auto crc = bt_compute_crc16(plain_bb, 10, uap);
  plain_bb[10] = crc[0];
  plain_bb[11] = crc[1];

  uint32_t clk26 = 0x00123456u;
  std::vector<uint8_t> enc_bb, dec_bb;
  bredr_e0_crypt(kcp, 16, master_bd_le, clk26, plain_bb, 12, enc_bb);
  CHECK(enc_bb[0] != plain_bb[0] || enc_bb[1] != plain_bb[1], "E0 encrypts Payload Header bytes 0..1");

  // Decrypt entire buffer from byte 0, recover LLID=2, plen=8, and verify CRC-16
  bredr_e0_crypt(kcp, 16, master_bd_le, clk26, enc_bb.data(), enc_bb.size(), dec_bb);
  uint8_t dec_llid = dec_bb[0] & 0x03u;
  int dec_plen = int((dec_bb[0] >> 3) | ((dec_bb[1] & 0x1Fu) << 5));
  CHECK(dec_llid == 2 && dec_plen == 8, "Decrypted E0 Payload Header yields LLID=2, plen=8");
  auto cc = bt_compute_crc16(dec_bb.data(), 2 + size_t(dec_plen), uap);
  CHECK(cc[0] == dec_bb[10] && cc[1] == dec_bb[11], "Decrypted E0 CRC-16 matches over [pay_hdr || pt]");
  std::printf("[PASS] test_e0_full_payload_header_decrypt\n");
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
  test_bredr_sc_h4_h5_h3_and_ccm();
  test_classic_aes_ccm_4b_mic_crc();
  test_bredr_legacy_e0_crypto();
  test_ble_legacy_stk();
  test_btstack_tlv_import();
  test_e0_full_payload_header_decrypt();
  if (g_fails) {
    std::fprintf(stderr, "\n=== FAILED: %d checks ===\n", g_fails);
    return 1;
  }
  std::printf("\n=== ALL UNIT TESTS PASSED ===\n");
  return 0;
}
