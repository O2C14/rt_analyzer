// Thread-safe packet store, Wireshark dissection overlay, spectrum ring, and throughput history.
#pragma once
#include "core/types.h"
#include "wireshark/ws_bridge.h"
#include <array>
#include <atomic>
#include <deque>
#include <mutex>
#include <shared_mutex>
#include <unordered_map>
#include <vector>

namespace rta {

struct PacketEntry {
  Packet pkt;
  bool   has_ws = false;
  WsResult ws;
};

struct ThroughputPoint {
  double t_sec = 0.0;
  float  kbps[7] = {0};   // indexed by Phy 0..6
};

class PacketStore {
 public:
  static constexpr size_t kMaxSpectrumRows = 512;
  static constexpr size_t kMaxTputPoints   = 300;   // 5 min @ 1 Hz or 60 s @ 5 Hz

  void clear();
  void set_fs_hz(double fs) { fs_hz_.store(fs > 1e6 ? fs : kDefaultFs, std::memory_order_relaxed); }
  double fs_hz() const { return fs_hz_.load(std::memory_order_relaxed); }

  // Producer: append a new analysed packet (assigns pkt.id = 1..N if 0)
  uint64_t append(Packet&& p);

  // Producer: attach Wireshark dissection result to an existing packet_id
  void attach_ws(WsResult&& res);

  // Retroactive update (e.g., after decryption): replaces packet & clears stale Wireshark dissection
  bool update_packet(uint64_t id, const Packet& updated);

  // Producer: push a new spectrum row
  void push_spectrum(const SpectrumRow& row);

  // UI / Reader queries (thread-safe snapshots)
  size_t count() const;
  bool   get_by_index(size_t idx, PacketEntry& out) const;
  bool   get_by_id(uint64_t id, PacketEntry& out) const;

  // Batch read under shared lock for fast ImGuiListClipper / Timing rendering
  template <typename Fn>
  void with_read_lock(Fn&& fn) const {
    std::shared_lock<std::shared_mutex> lk(pkt_mtx_);
    fn(pkts_);
  }

  // Spectrum snapshot (copies latest up to max_rows in chronological order)
  void copy_spectrum(std::vector<SpectrumRow>& out, size_t max_rows = kMaxSpectrumRows) const;
  bool latest_spectrum(SpectrumRow& out) const;
  void reset_peak_hold();
  void copy_peak_hold(std::array<float, 96>& out, int& nbins, int& lo_mhz) const;

  // Per-channel (0..78) packet counts & throughput history
  std::array<uint64_t, 79> channel_counts() const;
  std::vector<ThroughputPoint> throughput_history() const;

  // Export helpers
  bool export_pcapng(const std::string& path) const;
  bool export_csv(const std::string& path) const;

 private:
  std::atomic<double> fs_hz_{kDefaultFs};
  mutable std::shared_mutex pkt_mtx_;
  std::vector<PacketEntry> pkts_;
  std::unordered_map<uint64_t, size_t> id_to_idx_;
  uint64_t next_id_ = 1;
  std::array<uint64_t, 79> ch_counts_{};

  // Throughput bucket (0.5 s bins)
  double tput_bin_t0_ = -1.0;
  double tput_first_t_ = -1.0;
  std::array<uint64_t, 7> tput_bytes_{};
  std::deque<ThroughputPoint> tput_hist_;

  mutable std::mutex spec_mtx_;
  std::deque<SpectrumRow> spec_rows_;
  std::array<float, 96> peak_hold_{};
  bool peak_init_ = false;
  int  peak_nbins_ = 40;
  int  peak_lo_ = 2442;
};

}  // namespace rta
