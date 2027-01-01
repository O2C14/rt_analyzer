// Real-time multi-threaded analyzer engine:
//   IqSource -> SampleRing -> BurstDetector -> WorkerPool(N) -> ReorderBuffer
//     -> ProtocolLayer -> PacketStore + WiresharkBridge (tshark)
#pragma once
#include "core/packet_store.h"
#include "core/types.h"
#include "dsp/dsp.h"
#include "proto/proto.h"
#include "proto/key_store.h"
#include "source/iq_source.h"
#include "wireshark/ws_bridge.h"
#include <atomic>
#include <condition_variable>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <queue>
#include <string>
#include <thread>
#include <vector>

namespace rta {

struct EngineConfig {
  int  num_workers = 4;
  bool enable_wireshark = true;
  DetectorConfig det;
  DemodConfig    demod;
  WsConfig       ws;
};

class Engine {
 public:
  explicit Engine(const EngineConfig& cfg = {});
  ~Engine();

  bool start_live(const std::string& sock_path, int lo_mhz, int msps, std::string* err);
  bool start_replay(const std::string& wf0_path, double speed, bool loop, std::string* err);
  void stop();
  void clear();

  bool running() const { return running_.load(); }
  bool paused() const { return paused_.load(); }
  void set_paused(bool p) { paused_.store(p); }
  bool source_finished() const;

  // Wait until replay source finishes and all queued bursts + Wireshark dissections drain
  void wait_until_drained(int timeout_ms = 30000);

  // Runtime controls
  void set_threshold_db(float snr_db);
  void add_le_aa(uint32_t aa, int64_t crc_init);
  void add_bredr_lap(uint32_t lap, int uap);

  // Key management & retroactive decryption + secondary Wireshark dissection
  KeyStore& key_store() { return key_store_; }
  const KeyStore& key_store() const { return key_store_; }
  DecryptReport apply_key_to_target(const KeyEntry& key);
  DecryptReport apply_all_keys();

  // Data access for UI / CLI
  PacketStore& store() { return store_; }
  const PacketStore& store() const { return store_; }
  EngineStats stats() const;
  SourceInfo source_info() const;
  std::vector<LinkInfo> links() const;
  std::vector<DeviceInfo> devices() const;
  std::string wireshark_version() const;

 private:
  bool start_with_source(std::unique_ptr<IqSource> src, std::string* err);
  void detector_loop();
  void worker_loop(int wid);
  void reorder_loop();
  void flush_ready_packets(bool force_all);

  EngineConfig cfg_;
  SampleRing ring_;
  PacketStore store_;
  KeyStore key_store_;

  std::unique_ptr<IqSource> source_;
  std::unique_ptr<BurstDetector> detector_;
  std::unique_ptr<ProtocolLayer> proto_;
  std::unique_ptr<WiresharkBridge> ws_;

  std::atomic<bool> running_{false};
  std::atomic<bool> stop_flag_{false};
  std::atomic<bool> paused_{false};
  std::atomic<bool> det_done_{false};

  std::thread det_th_;
  std::vector<std::thread> worker_ths_;
  std::thread reorder_th_;

  // Burst job queue (detector -> workers)
  mutable std::mutex job_mtx_;
  std::condition_variable job_cv_;
  std::deque<BurstJob> job_q_;
  static constexpr size_t kMaxJobQueue = 4096;

  // Reorder buffer (workers -> protocol)
  struct PhyTimeCmp {
    bool operator()(const PhyPacket& a, const PhyPacket& b) const {
      return a.t_start > b.t_start;  // min-heap
    }
  };
  std::mutex reord_mtx_;
  std::condition_variable reord_cv_;
  std::map<uint64_t, int64_t> inflight_s0_;
  std::priority_queue<PhyPacket, std::vector<PhyPacket>, PhyTimeCmp> reord_pq_;

  // Stats
  std::atomic<uint64_t> bursts_{0}, bursts_wb_{0}, bursts_overrun_{0};
  std::atomic<uint64_t> phy_pkts_{0}, demod_fail_{0}, jobs_dropped_{0};
  std::atomic<uint64_t> pkts_le_{0}, pkts_le_ok_{0}, pkts_bredr_{0}, pkts_bredr_ok_{0};
  std::atomic<double>   worker_load_{0.0};
  std::vector<std::atomic<double>> per_worker_load_;
};

}  // namespace rta
