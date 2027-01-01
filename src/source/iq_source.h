// Raw sample ring + IQ sources (MT7927 live daemon, .wf0 file replay).
#pragma once
#include "core/types.h"
#include <atomic>
#include <complex>
#include <functional>
#include <string>
#include <thread>

namespace rta {

// Single-producer / multi-reader ring of packed MT7927 WF0 words (uint32: I = bits[27:16], Q = bits[11:0],
// 12-bit two's complement). Readers access by absolute sample index; data older than
// (write_pos - capacity + guard) is considered overwritten.
class SampleRing {
 public:
  explicit SampleRing(unsigned log2_capacity = 25);   // 2^25 samples = 0.84 s @ 40 MSps (128 MiB)
  ~SampleRing();
  size_t  capacity() const { return cap_; }
  int64_t write_pos() const { return wpos_.load(std::memory_order_acquire); }
  int64_t oldest_valid() const;                       // oldest sample index still safely readable
  // producer API
  void    push(const uint32_t* words, size_t n);      // copies and publishes n samples
  void    reset(int64_t start_index = 0);
  // optional consumer watermark for lossless offline file replay (ignored by live source)
  void    set_read_pos(int64_t pos) { rpos_.store(pos, std::memory_order_release); }
  int64_t read_pos() const { return rpos_.load(std::memory_order_acquire); }
  // consumer API (thread safe for many readers). Return false if [s0, s0+n) is no longer (or not yet) valid.
  bool    read_raw(int64_t s0, size_t n, uint32_t* out) const;
  bool    read_complex(int64_t s0, size_t n, std::complex<float>* out, bool remove_dc = false) const;
 private:
  uint32_t* buf_ = nullptr;
  size_t cap_ = 0, mask_ = 0;
  std::atomic<int64_t> wpos_{0};
  std::atomic<int64_t> rpos_{0};
};

// Unpack helpers
inline std::complex<float> wf0_to_cf(uint32_t w) {
  int32_t i = int32_t((w >> 16) & 0xFFF); if (i >= 2048) i -= 4096;
  int32_t q = int32_t(w & 0xFFF);         if (q >= 2048) q -= 4096;
  return {float(i), float(q)};
}
void unpack_wf0(const uint32_t* in, size_t n, std::complex<float>* out);  // NEON-optimized where possible

struct SourceInfo {
  double  fs_hz = kDefaultFs;
  int     lo_mhz = 2442;
  double  t0_wall = 0.0;        // unix time corresponding to sample index 0
  bool    live = false;
  std::string description;
};

class IqSource {
 public:
  virtual ~IqSource() = default;
  virtual bool start(SampleRing& ring, std::string* err) = 0;  // spawns its own reader thread
  virtual void stop() = 0;
  virtual bool running() const = 0;
  virtual SourceInfo info() const = 0;
  virtual bool tune(int lo_mhz, std::string* err) { (void)lo_mhz; if (err) *err = "not supported"; return false; }
  virtual bool set_gain(int lna, int lpf, int dig) { (void)lna; (void)lpf; (void)dig; return false; }
  virtual void fill_stats(EngineStats& st) const = 0;
  virtual bool finished() const { return false; }              // file source reached EOF (and not looping)
};

// Live MT7927 via the laptop-mt7927-sdr daemon unix socket (op "wstream" + SCM_RIGHTS dma_stream fd).
std::unique_ptr<IqSource> make_mt7927_source(const std::string& sock_path = "/tmp/mt7927-sdr.sock",
                                             int lo_mhz = 2442, int msps = 40);
// Replay of a .wf0 capture (+ optional .wf0.json metadata). speed: 1.0 = real time, 0 = as fast as possible.
std::unique_ptr<IqSource> make_file_source(const std::string& path, double speed = 1.0, bool loop = false);

}  // namespace rta
