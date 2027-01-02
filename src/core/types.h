// rt_analyzer core types shared by every module.
// Time base: absolute sample index at the capture sample rate (40 MSps -> 25 ns / sample).
#pragma once
#include <cstdint>
#include <cstddef>
#include <memory>
#include <string>
#include <vector>
#include <array>

namespace rta {

// ----------------------------------------------------------------------------------------------
// PHY identifiers (numbering identical to standard Bluetooth PHY numbering)
// ----------------------------------------------------------------------------------------------
enum class Phy : uint8_t {
  LE1M = 0, LE2M = 1, LECodedS2 = 2, LECodedS8 = 3,
  BR1M = 4, EDR2M = 5, EDR3M = 6,
  MHDT4M = 7, MHDT6M = 8, MHDT8M = 9,
  QHS_P2 = 10, QHS_P3 = 11, QHS_P4 = 12, QHS_P5 = 13, QHS_P6 = 14,
  Unknown = 255
};
const char* phy_name(Phy p);
inline bool phy_is_le(Phy p) { return p == Phy::LE1M || p == Phy::LE2M || p == Phy::LECodedS2 || p == Phy::LECodedS8; }
inline bool phy_is_mhdt(Phy p) { return p == Phy::MHDT4M || p == Phy::MHDT6M || p == Phy::MHDT8M; }
inline bool phy_is_qhs(Phy p) { return p == Phy::QHS_P2 || p == Phy::QHS_P3 || p == Phy::QHS_P4 || p == Phy::QHS_P5 || p == Phy::QHS_P6; }
inline bool phy_is_bredr(Phy p) { return p == Phy::BR1M || p == Phy::EDR2M || p == Phy::EDR3M || phy_is_mhdt(p) || phy_is_qhs(p); }

// Capture constants (MT7927 WF0 path)
constexpr double kDefaultFs = 40e6;      // 40 MSps complex
constexpr int    kBleAdvAA = 0x8E89BED6;
constexpr uint32_t kBleAdvCrcInit = 0x555555;

inline double samples_to_us(int64_t s, double fs = kDefaultFs) { return double(s) * 1e6 / fs; }
inline int64_t us_to_samples(double us, double fs = kDefaultFs) { return int64_t(us * fs / 1e6 + 0.5); }

// RF channel helpers: rf_ch 0..78 == 2402+rf_ch MHz. BLE channel index mapping.
int  ble_rf_to_idx(int rf_ch);      // rf_ch even 0..78 -> BLE channel index 0..39 (37/38/39 adv); -1 if odd
int  ble_idx_to_rf(int ble_idx);    // inverse

// ----------------------------------------------------------------------------------------------
// Front end -> workers
// ----------------------------------------------------------------------------------------------
struct BurstJob {
  uint64_t id = 0;
  int64_t  s0 = 0, s1 = 0;      // absolute sample indices [s0, s1) in the raw sample ring (already padded)
  int      off_mhz = 0;         // bin offset from LO in MHz (-19..+19); rf_ch = lo - 2402 + off (+/-40 alias)
  int      lo_mhz = 2442;
  float    peak_snr_db = 0.f;   // detector peak SNR
  float    noise_pwr = 0.f;     // detector noise floor (linear, per 1 MHz bin)
  float    sig_pwr = 0.f;       // detector mean burst power (linear)
  bool     wideband = false;    // detector flagged as wideband (4 MHz mHDT candidate)
  int      bw_bins = 1;         // contiguous active 1 MHz bins measured by detector
};

// One spectrum row for the waterfall / spectrum view (detector output).
struct SpectrumRow {
  int64_t t_sample = 0;               // sample index of row end
  int     lo_mhz = 2442;
  int     nbins = 40;                 // FFT bins (1 MHz each), bin k -> offset (k<n/2 ? k : k-n) MHz
  std::array<float, 96> pwr_db{};     // averaged power in dBFS per bin (first nbins valid), FFT-shifted order: index 0 == -n/2 MHz
  std::array<float, 96> peak_db{};
};

// ----------------------------------------------------------------------------------------------
// Workers (demodulators) -> protocol layer
// ----------------------------------------------------------------------------------------------
// Optional per-packet PHY diagnostics for the UI PHY inspector (kept small).
struct PhyDiag {
  float fs_hz = 8e6;                  // sample rate of the traces below
  std::vector<float> fm;              // instantaneous frequency (Hz) trace around the packet (decimated, <= 4096 pts)
  std::vector<float> mag;             // magnitude trace (same indexing as fm)
  std::vector<std::array<float, 2>> constellation; // EDR: derotated symbol points (I,Q) normalized; GFSK: empty
  std::vector<float> eye_soft;        // GFSK: soft decisions at symbol centres (Hz)
  int sym_start_idx = 0;              // index into fm/mag of the first payload symbol
  float sps = 8.f;                    // samples per symbol in the traces
};

struct PhyPacket {
  uint64_t id = 0;
  uint64_t burst_id = 0;
  Phy      phy = Phy::Unknown;
  int64_t  t_start = 0;          // absolute sample index (fs) of the first preamble bit (Ellisys "packet start")
  int64_t  t_end = 0;            // absolute sample index of the last demodulated bit
  int      rf_ch = -1;           // primary candidate 0..78 (in-band bin), -1 unknown
  int      rf_ch_alias = -1;     // the +/-40 MHz folded alias candidate (MT7927 CBW160 @ 40 MSps), -1 if none
  float    rssi_dbm = 0.f;       // approximate calibrated power
  float    snr_db = 0.f;
  float    cfo_hz = 0.f;
  float    timing_ppm = 0.f;
  float    evm_pct = 0.f;        // EDR only (RMS EVM %), 0 for GFSK
  float    fm_dev_hz = 0.f;      // GFSK measured peak deviation (Hz)

  // ---- BLE ----
  uint32_t aa = 0;
  uint8_t  aa_errs = 0;          // bit errors in preamble+AA match
  bool     aa_blind = false;     // AA found by blind search (not from the known table)
  // raw demodulated bits AFTER the access address, whitened, 1 bit per byte, OTA order (LSB first),
  // up to end of burst (the LL layer decides the length from the dewhitened header).
  std::vector<uint8_t> raw_bits;
  // If the demod already resolved channel/whitening + CRC (known AA with known CRCInit), fill these:
  bool     le_resolved = false;
  std::vector<uint8_t> le_pdu;   // dewhitened header+payload+CRC bytes
  bool     crc_checked = false;
  bool     crc_ok = false;

  // ---- BR/EDR ----
  uint32_t lap = 0;              // LAP from sync word (24 bit)
  uint64_t sync_word = 0;        // 64-bit sync word as received (LSB = first OTA bit)
  uint8_t  sw_errs = 0;          // bit errors vs ideal sync word
  bool     sw_blind = false;     // sync word found by blind BCH search
  bool     has_trailer = false;  // access code includes trailer (72 bit AC)
  // raw_bits (above) for BR/EDR = bits after the 64-bit sync word: 4 trailer + 54 header(FEC1/3, whitened)
  //   + BR payload bits (whitened) for BR packets.
  // EDR payload bits (after guard + EDR sync) stored separately, whitened, OTA order:
  std::vector<uint8_t> edr_bits;
  bool     edr_sync_found = false;

  std::shared_ptr<PhyDiag> diag; // may be null
};

// ----------------------------------------------------------------------------------------------
// Protocol layer output: analysed packet (what the UI lists)
// ----------------------------------------------------------------------------------------------
enum class PktKind : uint8_t { LE = 0, BREDR = 1, Marker = 2 };
enum class PktStatus : uint8_t { Ok = 0, CrcError = 1, HecError = 2, Partial = 3, Unknown = 4 };
enum class EncState : uint8_t { Unknown = 0, Plaintext = 1, Encrypted = 2, Decrypted = 3 };
inline const char* enc_state_name(EncState e) {
  switch (e) {
    case EncState::Plaintext: return "Plain";
    case EncState::Encrypted: return "Enc";
    case EncState::Decrypted: return "Dec";
    default: return "";
  }
}

struct Packet {
  uint64_t id = 0;                  // monotonically increasing in time order
  PktKind  kind = PktKind::LE;
  Phy      phy = Phy::Unknown;
  int64_t  t_start = 0;             // absolute sample index
  int64_t  t_end = 0;
  double   t_wall = 0.0;            // unix time of packet start
  int      rf_ch = -1;
  float    rssi_dbm = 0.f, snr_db = 0.f, cfo_hz = 0.f, timing_ppm = 0.f, evm_pct = 0.f;
  PktStatus status = PktStatus::Unknown;
  bool     crc_ok = false;

  // identity / grouping
  uint32_t aa = 0;                  // BLE
  uint32_t lap = 0;                 // BR/EDR
  int      uap = -1;                // BR/EDR UAP (-1 unknown)
  int      clk6 = -1;               // BR/EDR CLK1-6 used for dewhitening (-1 unknown)
  int32_t  clk26 = -1;              // BR/EDR 26-bit CLK[26:1] derived from FHS + clk6 (-1 unknown)
  int      lt_addr = -1;            // BR/EDR LT_ADDR
  uint32_t link_id = 0;             // stable id of the BLE connection / Classic piconet (0 = none/advertising)
  int      direction = 0;           // 0 unknown, 1 central->peripheral (M->S), 2 peripheral->central (S->M)
  std::string src, dst;             // device labels (addresses) when known

  // decoded bytes
  std::vector<uint8_t> bytes;       // BLE: AA(4)+PDU+CRC(3) ; BR/EDR: dewhitened header(3B packed 18 bit)+payload
  std::string type_name;            // e.g. "ADV_IND", "LL_DATA", "POLL", "2-DH5"
  std::string summary;              // own short summary (used until Wireshark info arrives)

  // encryption / decryption state & metadata for retroactive decryption
  EncState enc_state = EncState::Unknown;
  uint8_t  llid = 0;                // BLE LLID (1/2/3) or Classic payload LLID (0/1/2/3)
  uint32_t bt_hdr18 = 0;            // BR/EDR 18-bit packet header (for rebuilding DLT 255)
  bool     bt_hec_ok = false;       // BR/EDR HEC verified
  std::vector<uint8_t> raw_cipher;  // preserved encrypted payload bytes (incl. 4B MIC for BLE/SC)

  // pcap record for the Wireshark backend
  uint32_t dlt = 0;                 // 256 = BLUETOOTH_LE_LL_WITH_PHDR, 255 = BLUETOOTH_BREDR_BB
  std::vector<uint8_t> pcap_data;   // full record payload incl. pseudo header

  std::shared_ptr<PhyDiag> diag;
};

// Statistics counters (updated atomically or under a mutex by each module; read by UI)
struct EngineStats {
  // source
  uint64_t samples = 0, records = 0, discontinuities = 0, dropped_records = 0;
  double   source_rate_msps = 0.0;
  // detector
  uint64_t bursts = 0, bursts_wideband = 0, bursts_overrun = 0;
  double   detector_load = 0.0;      // fraction of real time used
  // workers
  uint64_t phy_pkts = 0, demod_fail = 0, jobs_dropped = 0;
  double   worker_load = 0.0;        // average busy fraction across workers
  int      queue_depth = 0;
  // protocol
  uint64_t pkts_le = 0, pkts_le_crc_ok = 0, pkts_bredr = 0, pkts_bredr_ok = 0;
  // wireshark
  uint64_t ws_sent = 0, ws_dissected = 0;
  double   ws_lag_ms = 0.0;
};

}  // namespace rta
