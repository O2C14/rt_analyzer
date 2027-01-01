// DSP interfaces: wideband burst detector + per-burst dual-mode demodulator.
#pragma once
#include "core/types.h"
#include <complex>
#include <functional>
#include <memory>
#include <vector>

namespace rta {

class SampleRing;

// Targets learned by the protocol layer and fed back to the demodulators (read-mostly snapshot,
// replaced atomically as a whole: std::atomic_load/std::atomic_store on shared_ptr<const KnownTargets>).
struct KnownTargets {
  struct LeConn {
    uint32_t aa = 0;
    uint32_t crc_init = 0;
    bool     crc_known = false;
    Phy      phy_hint = Phy::Unknown;   // last PHY seen (LE1M / LE2M)
  };
  struct Piconet {
    uint32_t lap = 0;
    int      uap = -1;                  // -1 unknown
  };
  std::vector<LeConn>  le;              // data-channel access addresses
  std::vector<Piconet> bredr;           // LAPs (GIAC 0x9E8B33 / LIAC 0x9E8B00 are implicit, always searched)
  uint64_t version = 0;
};

struct DetectorConfig {
  double fs_hz = 40e6;
  int    lo_mhz = 2442;
  float  snr_thresh_db = 10.0f;
  float  min_dur_us = 40.0f;
  float  merge_gap_us = 25.0f;
  float  pad_us = 40.0f;
  float  max_burst_us = 3600.0f;        // longest legal packet (3-DH5 ~2.9 ms) + margin; longer => split
  int    spectrum_rows_per_sec = 200;   // rate of SpectrumRow emission for the UI
};

// Streaming wideband burst detector. Runs in ONE dedicated thread, consumes the SampleRing in order.
class BurstDetector {
 public:
  using BurstCb = std::function<void(BurstJob&&)>;
  using SpecCb  = std::function<void(const SpectrumRow&)>;
  virtual ~BurstDetector() = default;
  // Process all samples available in [next_pos, ring.write_pos()). Returns the new next_pos.
  // Emits closed bursts through on_burst (in order of burst end) and spectrum rows through on_spec.
  virtual int64_t process(const SampleRing& ring, int64_t next_pos) = 0;
  // Lowest sample index of any burst still open inside the detector (used as reorder watermark);
  // returns next_pos if none.
  virtual int64_t open_watermark() const = 0;
  virtual void set_lo(int lo_mhz) = 0;
  virtual void set_threshold(float snr_db) = 0;
  virtual double load() const = 0;       // fraction of real time spent (0..1+)
};
std::unique_ptr<BurstDetector> make_burst_detector(const DetectorConfig& cfg,
                                                   BurstDetector::BurstCb on_burst,
                                                   BurstDetector::SpecCb on_spec);

struct DemodConfig {
  double fs_hz = 40e6;
  bool   blind_le = true;          // blind BLE access-address discovery (preamble + AA + CRCInit back-calculation)
  bool   blind_bredr = true;       // blind BR/EDR sync word (BCH codeword) discovery
  bool   keep_diag = true;         // attach PhyDiag traces
  int    aa_tol = 1;               // allowed bit errors in preamble+AA for known AAs
  int    sw_tol = 4;               // allowed bit errors in 64-bit sync word for known LAPs
};

// Per-burst demodulator: NOT shared between threads (one instance per worker thread).
class BurstDemodulator {
 public:
  virtual ~BurstDemodulator() = default;
  // iq40: raw complex samples of the burst at fs_hz (job.s0 .. job.s1), DC not removed.
  // Appends zero or more PHY packets to out (t_start/t_end in absolute sample indices).
  virtual void process(const BurstJob& job, const std::complex<float>* iq40, size_t n,
                       const KnownTargets& targets, std::vector<PhyPacket>& out) = 0;
};
std::unique_ptr<BurstDemodulator> make_burst_demodulator(const DemodConfig& cfg);

}  // namespace rta
