#include "core/types.h"
#include "dsp/demod_edr.h"
#include "dsp/demod_gfsk.h"
#include "dsp/demod_mhdt.h"
#include "dsp/demod_gfsk.h"
#include "proto/bt_crc_whiten.h"
#include "proto/proto.h"
#include "wireshark/ws_bridge.h"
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
  if (g_fails) {
    std::fprintf(stderr, "\n=== FAILED: %d checks ===\n", g_fails);
    return 1;
  }
  std::printf("\n=== ALL UNIT TESTS PASSED ===\n");
  return 0;
}
