#include "source/iq_source.h"
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace rta {

namespace {

double json_get_double(const std::string& s, const char* key, double def) {
  std::string pat = std::string("\"") + key + "\"";
  auto p = s.find(pat);
  if (p == std::string::npos) return def;
  p = s.find(':', p + pat.size());
  if (p == std::string::npos) return def;
  ++p;
  while (p < s.size() && (s[p] == ' ' || s[p] == '\t')) ++p;
  return std::strtod(s.c_str() + p, nullptr);
}

class FileSource : public IqSource {
 public:
  FileSource(std::string path, double speed, bool loop)
      : path_(std::move(path)), speed_(speed), loop_(loop) {
    info_.fs_hz = kDefaultFs;
    info_.lo_mhz = 2442;
    info_.live = false;
    info_.description = "Replay: " + path_;
    // Load optional .wf0.json metadata
    std::ifstream jf(path_ + ".json");
    if (jf) {
      std::ostringstream ss;
      ss << jf.rdbuf();
      std::string js = ss.str();
      info_.lo_mhz = int(json_get_double(js, "lo_mhz", 2442.0) + 0.5);
      info_.fs_hz  = json_get_double(js, "fs_hz", kDefaultFs);
      info_.t0_wall = json_get_double(js, "t0_wall", 0.0);
    }
    if (info_.t0_wall <= 0.0) {
      info_.t0_wall = std::chrono::duration<double>(
                          std::chrono::system_clock::now().time_since_epoch())
                          .count();
    }
  }

  ~FileSource() override { stop(); }

  bool start(SampleRing& ring, std::string* err) override {
    stop();
    fp_ = std::fopen(path_.c_str(), "rb");
    if (!fp_) {
      if (err) *err = "Cannot open " + path_;
      return false;
    }
    ring_ = &ring;
    samples_.store(0);
    records_.store(0);
    rate_msps_.store(0.0);
    finished_.store(false);
    stop_flag_.store(false);
    running_.store(true);
    th_ = std::thread(&FileSource::loop_fn, this);
    return true;
  }

  void stop() override {
    stop_flag_.store(true);
    if (th_.joinable()) th_.join();
    if (fp_) {
      std::fclose(fp_);
      fp_ = nullptr;
    }
    running_.store(false);
  }

  bool running() const override { return running_.load(); }
  bool finished() const override { return finished_.load(); }
  SourceInfo info() const override { return info_; }

  void fill_stats(EngineStats& st) const override {
    st.samples = samples_.load(std::memory_order_relaxed);
    st.records = records_.load(std::memory_order_relaxed);
    st.discontinuities = 0;
    st.dropped_records = 0;
    st.source_rate_msps = rate_msps_.load(std::memory_order_relaxed);
  }

 private:
  void loop_fn() {
    // 400,000 samples = 10 ms @ 40 MSps
    constexpr size_t kChunk = 400000;
    std::vector<uint32_t> buf(kChunk);

    auto t0 = std::chrono::steady_clock::now();
    auto t_rate = t0;
    uint64_t total_pushed = 0;
    uint64_t rate_samps = 0;

    while (!stop_flag_.load(std::memory_order_relaxed)) {
      size_t got = std::fread(buf.data(), sizeof(uint32_t), kChunk, fp_);
      if (got == 0) {
        if (loop_) {
          std::fseek(fp_, 0, SEEK_SET);
          continue;
        }
        finished_.store(true);
        break;
      }

      // Lossless backpressure for offline file replay: never overwrite unread samples in ring!
      while (!stop_flag_.load(std::memory_order_relaxed)) {
        int64_t lead = ring_->write_pos() - ring_->read_pos();
        if (lead < int64_t(ring_->capacity() / 2)) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
      }
      if (stop_flag_.load(std::memory_order_relaxed)) break;

      ring_->push(buf.data(), got);
      total_pushed += got;
      samples_.fetch_add(got, std::memory_order_relaxed);
      records_.fetch_add(1, std::memory_order_relaxed);

      rate_samps += got;
      auto now = std::chrono::steady_clock::now();
      double dt_r = std::chrono::duration<double>(now - t_rate).count();
      if (dt_r >= 0.2) {
        rate_msps_.store(double(rate_samps) / (dt_r * 1e6), std::memory_order_relaxed);
        rate_samps = 0;
        t_rate = now;
      }

      if (speed_ > 0.0) {
        double target_s = double(total_pushed) / (info_.fs_hz * speed_);
        double elapsed_s = std::chrono::duration<double>(now - t0).count();
        if (target_s > elapsed_s + 0.001) {
          auto sleep_us = int64_t((target_s - elapsed_s) * 1e6);
          if (sleep_us > 50000) sleep_us = 50000;
          std::this_thread::sleep_for(std::chrono::microseconds(sleep_us));
        }
      }
    }
    running_.store(false);
  }

  std::string path_;
  double speed_ = 1.0;
  bool loop_ = false;
  SourceInfo info_;
  FILE* fp_ = nullptr;
  SampleRing* ring_ = nullptr;

  std::atomic<bool> stop_flag_{false};
  std::atomic<bool> running_{false};
  std::atomic<bool> finished_{false};
  std::thread th_;

  std::atomic<uint64_t> samples_{0}, records_{0};
  std::atomic<double> rate_msps_{0.0};
};

}  // namespace

std::unique_ptr<IqSource> make_file_source(const std::string& path, double speed, bool loop) {
  return std::make_unique<FileSource>(path, speed, loop);
}

}  // namespace rta
