#include "source/iq_source.h"
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>

#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <pthread.h>
#include <sched.h>
#if defined(__ARM_NEON) || defined(__aarch64__)
#include <arm_neon.h>
#endif

namespace rta {

namespace {

// Minimal JSON field extractors for the tiny daemon control replies
bool json_get_bool(const std::string& s, const char* key, bool def = false) {
  std::string pat = std::string("\"") + key + "\"";
  auto p = s.find(pat);
  if (p == std::string::npos) return def;
  p = s.find(':', p + pat.size());
  if (p == std::string::npos) return def;
  auto t = s.find("true", p);
  auto f = s.find("false", p);
  if (t != std::string::npos && (f == std::string::npos || t < f) && t - p < 8) return true;
  return false;
}

int64_t json_get_int(const std::string& s, const char* key, int64_t def = 0) {
  std::string pat = std::string("\"") + key + "\"";
  auto p = s.find(pat);
  if (p == std::string::npos) return def;
  p = s.find(':', p + pat.size());
  if (p == std::string::npos) return def;
  ++p;
  while (p < s.size() && (s[p] == ' ' || s[p] == '\t')) ++p;
  return std::strtoll(s.c_str() + p, nullptr, 10);
}

bool send_all(int fd, const void* buf, size_t len) {
  const uint8_t* p = static_cast<const uint8_t*>(buf);
  while (len > 0) {
    ssize_t w = ::send(fd, p, len, MSG_NOSIGNAL);
    if (w < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    p += w;
    len -= size_t(w);
  }
  return true;
}

bool read_line(int fd, std::string& out, int timeout_ms = 5000) {
  out.clear();
  char c;
  while (true) {
    pollfd pfd{fd, POLLIN, 0};
    int pr = ::poll(&pfd, 1, timeout_ms);
    if (pr <= 0) return false;
    ssize_t r = ::read(fd, &c, 1);
    if (r <= 0) return false;
    if (c == '\n') return true;
    out.push_back(c);
    if (out.size() > 65536) return false;
  }
}

int recv_fd_scm(int sock) {
  char buf[16];
  struct iovec iov{buf, sizeof(buf)};
  alignas(struct cmsghdr) char cbuf[CMSG_SPACE(sizeof(int))];
  struct msghdr msg{};
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_control = cbuf;
  msg.msg_controllen = sizeof(cbuf);
  pollfd pfd{sock, POLLIN, 0};
  if (::poll(&pfd, 1, 5000) <= 0) return -1;
  ssize_t n = ::recvmsg(sock, &msg, 0);
  if (n < 0) return -1;
  for (struct cmsghdr* cm = CMSG_FIRSTHDR(&msg); cm; cm = CMSG_NXTHDR(&msg, cm)) {
    if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
      int fd = -1;
      std::memcpy(&fd, CMSG_DATA(cm), sizeof(int));
      return fd;
    }
  }
  return -1;
}

int connect_unix(const std::string& path, std::string* err) {
  int s = ::socket(AF_UNIX, SOCK_STREAM, 0);
  if (s < 0) {
    if (err) *err = std::string("socket(): ") + std::strerror(errno);
    return -1;
  }
  struct sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  std::snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path.c_str());
  if (::connect(s, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0) {
    if (err) *err = std::string("connect(") + path + "): " + std::strerror(errno);
    ::close(s);
    return -1;
  }
  return s;
}

class Mt7927Source : public IqSource {
 public:
  Mt7927Source(std::string sock, int lo_mhz, int msps)
      : sock_path_(std::move(sock)), req_lo_mhz_(lo_mhz), msps_(msps) {
    info_.fs_hz = double(msps) * 1e6;
    info_.lo_mhz = lo_mhz;
    info_.live = true;
    info_.description = "MT7927 Live (" + sock_path_ + ")";
  }

  ~Mt7927Source() override { stop(); }

  bool start(SampleRing& ring, std::string* err) override {
    stop();
    ring_ = &ring;

    int s = connect_unix(sock_path_, err);
    if (s < 0) return false;

    auto rpc = [&](const std::string& req, std::string& rep) -> bool {
      std::string line = req + "\n";
      if (!send_all(s, line.data(), line.size())) return false;
      return read_line(s, rep, 10000);
    };

    std::string rep;
    if (!rpc("{\"op\":\"info\"}", rep)) {
      if (err) *err = "MT7927 daemon did not reply to info";
      ::close(s);
      return false;
    }
    int cur_lo = int((json_get_int(rep, "freq_hz", 2442000000LL) + 500000LL) / 1000000LL);
    if (req_lo_mhz_ > 0 && req_lo_mhz_ != cur_lo) {
      char buf[128];
      std::snprintf(buf, sizeof(buf), "{\"op\":\"tune\",\"mhz\":%d}", req_lo_mhz_);
      if (!rpc(buf, rep) || !json_get_bool(rep, "ok")) {
        if (err) *err = "MT7927 tune failed: " + rep;
        ::close(s);
        return false;
      }
      cur_lo = int((json_get_int(rep, "freq_hz", int64_t(req_lo_mhz_) * 1000000LL) + 500000LL) / 1000000LL);
    }

    // Start wstream (retry once if cold-start DMA fails)
    int dma_fd = -1;
    int rec_sz = 8208;
    for (int attempt = 0; attempt < 2; ++attempt) {
      char buf[128];
      std::snprintf(buf, sizeof(buf), "{\"op\":\"wstream\",\"msps\":%d}", msps_);
      if (!rpc(buf, rep) || !json_get_bool(rep, "ok")) {
        if (err) *err = "MT7927 wstream failed: " + rep;
        ::close(s);
        return false;
      }
      rec_sz = int(json_get_int(rep, "record", 8208));
      const char* fd_req = "{\"op\":\"fd\"}\n";
      if (!send_all(s, fd_req, std::strlen(fd_req))) {
        if (err) *err = "MT7927 send fd op failed";
        ::close(s);
        return false;
      }
      dma_fd = recv_fd_scm(s);
      if (dma_fd >= 0) break;
      rpc("{\"op\":\"stop\"}", rep);
    }
    if (dma_fd < 0) {
      if (err) *err = "MT7927 did not send dma_stream fd";
      ::close(s);
      return false;
    }

    ctrl_fd_ = s;
    dma_fd_ = dma_fd;
    rec_sz_ = rec_sz;
    {
      std::lock_guard<std::mutex> lk(info_mtx_);
      info_.lo_mhz = cur_lo;
      info_.fs_hz = double(msps_) * 1e6;
      info_.t0_wall = std::chrono::duration<double>(
                          std::chrono::system_clock::now().time_since_epoch())
                          .count();
    }
    samples_.store(0);
    records_.store(0);
    disc_.store(0);
    dropped_.store(0);
    rate_msps_.store(0.0);

    stop_flag_.store(false);
    running_.store(true);
    th_ = std::thread(&Mt7927Source::reader_loop, this);
    return true;
  }

  void stop() override {
    stop_flag_.store(true);
    if (th_.joinable()) th_.join();
    if (dma_fd_ >= 0) {
      ::close(dma_fd_);
      dma_fd_ = -1;
    }
    if (ctrl_fd_ >= 0) {
      const char* st = "{\"op\":\"stop\"}\n";
      send_all(ctrl_fd_, st, std::strlen(st));
      std::string rep;
      read_line(ctrl_fd_, rep, 2000);
      ::close(ctrl_fd_);
      ctrl_fd_ = -1;
    }
    running_.store(false);
  }

  bool running() const override { return running_.load(); }

  SourceInfo info() const override {
    std::lock_guard<std::mutex> lk(info_mtx_);
    return info_;
  }

  bool tune(int lo_mhz, std::string* err) override {
    // Re-tune requires stopping and restarting wstream cleanly via Engine, or updating req_lo_mhz_
    req_lo_mhz_ = lo_mhz;
    if (!running()) {
      std::lock_guard<std::mutex> lk(info_mtx_);
      info_.lo_mhz = lo_mhz;
      return true;
    }
    if (err) *err = "stop/start stream to retune";
    return false;
  }

  void fill_stats(EngineStats& st) const override {
    st.samples = samples_.load(std::memory_order_relaxed);
    st.records = records_.load(std::memory_order_relaxed);
    st.discontinuities = disc_.load(std::memory_order_relaxed);
    st.dropped_records = dropped_.load(std::memory_order_relaxed);
    st.source_rate_msps = rate_msps_.load(std::memory_order_relaxed);
  }

 private:
  void reader_loop() {
    // Pin DMA reader thread to highest-clock big core if available
    {
      long ncpu = ::sysconf(_SC_NPROCESSORS_ONLN);
      if (ncpu > 1) {
        cpu_set_t cs;
        CPU_ZERO(&cs);
        CPU_SET(int(ncpu - 1), &cs);
        ::pthread_setaffinity_np(::pthread_self(), sizeof(cs), &cs);
      }
    }
    const size_t rec_sz = size_t(rec_sz_);
    const size_t batch_recs = 512;
    std::vector<uint8_t> raw(rec_sz * batch_recs);
    std::vector<uint32_t> wf0(batch_recs * 1024);

    auto t_rate = std::chrono::steady_clock::now();
    uint64_t rate_samps = 0;
    uint64_t prev_seq = 0;
    bool have_seq = false;

    while (!stop_flag_.load(std::memory_order_relaxed)) {
      pollfd pfd{dma_fd_, POLLIN, 0};
      int pr = ::poll(&pfd, 1, 200);
      if (pr < 0) {
        if (errno == EINTR) continue;
        break;
      }
      if (pr == 0) continue;

      ssize_t n = ::read(dma_fd_, raw.data(), raw.size());
      if (n <= 0) {
        if (n < 0 && errno == EINTR) continue;
        break;
      }
      size_t nrec = size_t(n) / rec_sz;
      if (nrec == 0) continue;

      size_t out_n = 0;
      uint64_t disc_add = 0;
      uint64_t drop_add = 0;
      bool err_hit = false;

      for (size_t r = 0; r < nrec; ++r) {
        const uint32_t* w = reinterpret_cast<const uint32_t*>(raw.data() + r * rec_sz);
        uint64_t seq = uint64_t(w[0]) | (uint64_t(w[1]) << 32);
        uint32_t flags = w[2];
        if (have_seq && seq > prev_seq + 1) {
          drop_add += (seq - prev_seq - 1);
        }
        prev_seq = seq;
        have_seq = true;
        if (flags & 1u) ++disc_add;
        if (flags & 2u) { err_hit = true; break; }

        // Band 0 layout: 512 groups of 4 uint32 words; words [0],[1] are WF0 samples (1024/record)
        const uint32_t* pay = w + 4;
        uint32_t* dst = wf0.data() + out_n;
#if defined(__ARM_NEON) || defined(__aarch64__)
        for (size_t k = 0; k < 512; k += 4) {
          uint32x4x4_t v = vld4q_u32(pay + 4 * k);
          uint32x4x2_t pair = {{v.val[0], v.val[1]}};
          vst2q_u32(dst + 2 * k, pair);
        }
#else
        for (size_t k = 0; k < 512; ++k) {
          dst[2 * k]     = pay[4 * k];
          dst[2 * k + 1] = pay[4 * k + 1];
        }
#endif
        out_n += 1024;
      }

      if (out_n > 0) {
        ring_->push(wf0.data(), out_n);
        samples_.fetch_add(out_n, std::memory_order_relaxed);
        records_.fetch_add(nrec, std::memory_order_relaxed);
        if (disc_add) disc_.fetch_add(disc_add, std::memory_order_relaxed);
        if (drop_add) dropped_.fetch_add(drop_add, std::memory_order_relaxed);

        rate_samps += out_n;
        auto now = std::chrono::steady_clock::now();
        double dt = std::chrono::duration<double>(now - t_rate).count();
        if (dt >= 0.25) {
          rate_msps_.store(double(rate_samps) / (dt * 1e6), std::memory_order_relaxed);
          rate_samps = 0;
          t_rate = now;
        }
      }
      if (err_hit) break;
    }
    running_.store(false);
  }

  std::string sock_path_;
  int req_lo_mhz_ = 2442;
  int msps_ = 40;
  int ctrl_fd_ = -1;
  int dma_fd_ = -1;
  int rec_sz_ = 8208;
  SampleRing* ring_ = nullptr;

  mutable std::mutex info_mtx_;
  SourceInfo info_;
  std::atomic<bool> stop_flag_{false};
  std::atomic<bool> running_{false};
  std::thread th_;

  std::atomic<uint64_t> samples_{0}, records_{0}, disc_{0}, dropped_{0};
  std::atomic<double> rate_msps_{0.0};
};

}  // namespace

std::unique_ptr<IqSource> make_mt7927_source(const std::string& sock_path, int lo_mhz, int msps) {
  return std::make_unique<Mt7927Source>(sock_path, lo_mhz, msps);
}

}  // namespace rta
