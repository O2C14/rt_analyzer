#include "app/engine.h"
#include <algorithm>
#include <chrono>
#include <cmath>
#include <complex>

namespace rta {

Engine::Engine(const EngineConfig& cfg)
    : cfg_(cfg), ring_(25), per_worker_load_(size_t(std::max(1, cfg.num_workers))) {
  for (auto& a : per_worker_load_) a.store(0.0);

  proto_ = make_protocol_layer([this](Packet&& pkt) {
    if (paused_.load(std::memory_order_relaxed)) return;
    if (pkt.kind == PktKind::LE) {
      pkts_le_.fetch_add(1, std::memory_order_relaxed);
      if (pkt.crc_ok) pkts_le_ok_.fetch_add(1, std::memory_order_relaxed);
    } else if (pkt.kind == PktKind::BREDR) {
      pkts_bredr_.fetch_add(1, std::memory_order_relaxed);
      if (pkt.crc_ok) pkts_bredr_ok_.fetch_add(1, std::memory_order_relaxed);
    }
    Packet ws_copy;
    if (cfg_.enable_wireshark && ws_ && ws_->running()) {
      ws_copy.t_start = pkt.t_start;
      ws_copy.t_wall = pkt.t_wall;
      ws_copy.dlt = pkt.dlt;
      ws_copy.pcap_data = pkt.pcap_data;
    }
    uint64_t id = store_.append(std::move(pkt));
    if (cfg_.enable_wireshark && ws_ && ws_->running() && !ws_copy.pcap_data.empty()) {
      ws_copy.id = id;
      ws_->submit(ws_copy);
    }
  });

  if (cfg_.enable_wireshark) {
    ws_ = make_wireshark_bridge([this](WsResult&& res) {
      store_.attach_ws(std::move(res));
    });
  }
}

Engine::~Engine() {
  stop();
}

bool Engine::start_live(const std::string& sock_path, int lo_mhz, int msps, std::string* err) {
  return start_with_source(make_mt7927_source(sock_path, lo_mhz, msps), err);
}

bool Engine::start_replay(const std::string& wf0_path, double speed, bool loop, std::string* err) {
  return start_with_source(make_file_source(wf0_path, speed, loop), err);
}

bool Engine::start_with_source(std::unique_ptr<IqSource> src, std::string* err) {
  stop();
  ring_.reset(0);
  bursts_.store(0);
  bursts_wb_.store(0);
  bursts_overrun_.store(0);
  phy_pkts_.store(0);
  demod_fail_.store(0);
  jobs_dropped_.store(0);
  pkts_le_.store(0);
  pkts_le_ok_.store(0);
  pkts_bredr_.store(0);
  pkts_bredr_ok_.store(0);
  det_done_.store(false);

  if (cfg_.enable_wireshark && ws_) {
    std::string werr;
    if (!ws_->running()) ws_->start(cfg_.ws, &werr);
  }

  if (!src->start(ring_, err)) return false;
  source_ = std::move(src);
  auto si = source_->info();

  DetectorConfig dc = cfg_.det;
  dc.fs_hz = si.fs_hz;
  dc.lo_mhz = si.lo_mhz;
  cfg_.demod.fs_hz = si.fs_hz;
  proto_->set_time_base(si.fs_hz, si.t0_wall);

  detector_ = make_burst_detector(
      dc,
      [this](BurstJob&& job) {
        bursts_.fetch_add(1, std::memory_order_relaxed);
        if (job.wideband) bursts_wb_.fetch_add(1, std::memory_order_relaxed);
        {
          std::lock_guard<std::mutex> lk(reord_mtx_);
          inflight_s0_[job.id] = job.s0;
        }
        bool dropped = false;
        {
          std::lock_guard<std::mutex> lk(job_mtx_);
          if (job_q_.size() >= kMaxJobQueue) {
            dropped = true;
          } else {
            job_q_.push_back(std::move(job));
          }
        }
        if (dropped) {
          jobs_dropped_.fetch_add(1, std::memory_order_relaxed);
          std::lock_guard<std::mutex> lk(reord_mtx_);
          inflight_s0_.erase(job.id);
        } else {
          job_cv_.notify_one();
        }
      },
      [this](const SpectrumRow& row) {
        store_.push_spectrum(row);
      });

  stop_flag_.store(false);
  running_.store(true);

  int nw = std::max(1, cfg_.num_workers);
  worker_ths_.reserve(size_t(nw));
  for (int i = 0; i < nw; ++i) {
    worker_ths_.emplace_back(&Engine::worker_loop, this, i);
  }
  reorder_th_ = std::thread(&Engine::reorder_loop, this);
  det_th_ = std::thread(&Engine::detector_loop, this);
  return true;
}

void Engine::stop() {
  stop_flag_.store(true);
  if (source_) source_->stop();
  job_cv_.notify_all();
  reord_cv_.notify_all();

  if (det_th_.joinable()) det_th_.join();
  for (auto& t : worker_ths_) if (t.joinable()) t.join();
  worker_ths_.clear();
  if (reorder_th_.joinable()) reorder_th_.join();

  {
    std::lock_guard<std::mutex> lk(job_mtx_);
    job_q_.clear();
  }
  {
    std::lock_guard<std::mutex> lk(reord_mtx_);
    inflight_s0_.clear();
    while (!reord_pq_.empty()) reord_pq_.pop();
  }
  source_.reset();
  detector_.reset();
  running_.store(false);
}

void Engine::clear() {
  store_.clear();
  proto_->reset();
  if (ws_ && ws_->running()) ws_->reset();
  pkts_le_.store(0);
  pkts_le_ok_.store(0);
  pkts_bredr_.store(0);
  pkts_bredr_ok_.store(0);
}

bool Engine::source_finished() const {
  return source_ && source_->finished();
}

void Engine::wait_until_drained(int timeout_ms) {
  auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
  while (std::chrono::steady_clock::now() < deadline) {
    bool src_done = !source_ || source_->finished() || !source_->running();
    bool dd = det_done_.load();
    size_t jq = 0, inf = 0, pq = 0;
    {
      std::lock_guard<std::mutex> lk(job_mtx_);
      jq = job_q_.size();
    }
    {
      std::lock_guard<std::mutex> lk(reord_mtx_);
      inf = inflight_s0_.size();
      pq = reord_pq_.size();
    }
    bool ws_done = true;
    if (cfg_.enable_wireshark && ws_ && ws_->running()) {
      EngineStats st;
      ws_->fill_stats(st);
      if (st.ws_dissected < st.ws_sent) ws_done = false;
    }
    if (src_done && dd && jq == 0 && inf == 0 && pq == 0 && ws_done) break;
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
}

void Engine::set_threshold_db(float snr_db) {
  cfg_.det.snr_thresh_db = snr_db;
  if (detector_) detector_->set_threshold(snr_db);
}

void Engine::add_le_aa(uint32_t aa, int64_t crc_init) {
  if (proto_) proto_->add_le_aa(aa, crc_init);
}

void Engine::add_bredr_lap(uint32_t lap, int uap) {
  if (proto_) proto_->add_bredr_lap(lap, uap);
}

SourceInfo Engine::source_info() const {
  if (source_) return source_->info();
  return {};
}

std::vector<LinkInfo> Engine::links() const {
  return proto_ ? proto_->links() : std::vector<LinkInfo>{};
}

std::vector<DeviceInfo> Engine::devices() const {
  return proto_ ? proto_->devices() : std::vector<DeviceInfo>{};
}

std::string Engine::wireshark_version() const {
  return ws_ ? ws_->version() : "";
}

EngineStats Engine::stats() const {
  EngineStats st;
  if (source_) source_->fill_stats(st);
  st.bursts = bursts_.load(std::memory_order_relaxed);
  st.bursts_wideband = bursts_wb_.load(std::memory_order_relaxed);
  st.bursts_overrun = bursts_overrun_.load(std::memory_order_relaxed);
  if (detector_) st.detector_load = detector_->load();
  st.phy_pkts = phy_pkts_.load(std::memory_order_relaxed);
  st.demod_fail = demod_fail_.load(std::memory_order_relaxed);
  st.jobs_dropped = jobs_dropped_.load(std::memory_order_relaxed);
  {
    std::lock_guard<std::mutex> lk(job_mtx_);
    st.queue_depth = int(job_q_.size());
  }
  double wsum = 0.0;
  for (const auto& a : per_worker_load_) wsum += a.load(std::memory_order_relaxed);
  st.worker_load = per_worker_load_.empty() ? 0.0 : (wsum / double(per_worker_load_.size()));
  st.pkts_le = pkts_le_.load(std::memory_order_relaxed);
  st.pkts_le_crc_ok = pkts_le_ok_.load(std::memory_order_relaxed);
  st.pkts_bredr = pkts_bredr_.load(std::memory_order_relaxed);
  st.pkts_bredr_ok = pkts_bredr_ok_.load(std::memory_order_relaxed);
  if (ws_) ws_->fill_stats(st);
  return st;
}

void Engine::detector_loop() {
  int64_t next_pos = 0;
  while (!stop_flag_.load(std::memory_order_relaxed)) {
    int64_t after = detector_->process(ring_, next_pos);
    if (after == next_pos) {
      if (source_ && source_->finished()) {
        // Done processing all samples in replay file!
        det_done_.store(true);
        reord_cv_.notify_all();
        break;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    } else {
      next_pos = after;
      reord_cv_.notify_one();
    }
  }
  det_done_.store(true);
  job_cv_.notify_all();
  reord_cv_.notify_all();
}

void Engine::worker_loop(int wid) {
  auto demod = make_burst_demodulator(cfg_.demod);
  std::vector<std::complex<float>> iq;
  std::vector<PhyPacket> out;
  iq.reserve(200000);

  auto t_win = std::chrono::steady_clock::now();
  double busy_s = 0.0;

  while (true) {
    BurstJob job;
    {
      std::unique_lock<std::mutex> lk(job_mtx_);
      job_cv_.wait(lk, [&] {
        return stop_flag_.load() || !job_q_.empty() || (det_done_.load() && job_q_.empty());
      });
      if (job_q_.empty()) {
        if (stop_flag_.load() || det_done_.load()) break;
        continue;
      }
      job = std::move(job_q_.front());
      job_q_.pop_front();
    }

    auto t0 = std::chrono::steady_clock::now();
    size_t n = size_t(std::max<int64_t>(0, job.s1 - job.s0));
    out.clear();

    if (n > 0 && n <= 300000) {
      iq.resize(n);
      if (ring_.read_complex(job.s0, n, iq.data(), /*remove_dc=*/false)) {
        auto tgt = proto_->targets();
        demod->process(job, iq.data(), n, *tgt, out);
        if (out.empty()) demod_fail_.fetch_add(1, std::memory_order_relaxed);
        else             phy_pkts_.fetch_add(out.size(), std::memory_order_relaxed);
      } else {
        bursts_overrun_.fetch_add(1, std::memory_order_relaxed);
      }
    }

    {
      std::lock_guard<std::mutex> lk(reord_mtx_);
      inflight_s0_.erase(job.id);
      for (auto& pp : out) reord_pq_.push(std::move(pp));
    }
    reord_cv_.notify_one();

    auto t1 = std::chrono::steady_clock::now();
    busy_s += std::chrono::duration<double>(t1 - t0).count();
    double win_dt = std::chrono::duration<double>(t1 - t_win).count();
    if (win_dt >= 0.25) {
      per_worker_load_[size_t(wid)].store(std::min(1.0, busy_s / win_dt), std::memory_order_relaxed);
      busy_s = 0.0;
      t_win = t1;
    }
  }
}

void Engine::flush_ready_packets(bool force_all) {
  std::vector<PhyPacket> ready;
  int64_t safe_rpos = 0;
  {
    std::lock_guard<std::mutex> lk(reord_mtx_);
    int64_t wm = force_all ? INT64_MAX : detector_->open_watermark();
    if (!force_all) {
      for (const auto& kv : inflight_s0_) {
        if (kv.second < wm) wm = kv.second;
      }
      safe_rpos = wm;
    }
    while (!reord_pq_.empty() && reord_pq_.top().t_start <= wm) {
      ready.push_back(std::move(const_cast<PhyPacket&>(reord_pq_.top())));
      reord_pq_.pop();
    }
  }
  if (!force_all && safe_rpos > 0) ring_.set_read_pos(safe_rpos);
  for (auto& pp : ready) {
    proto_->push(std::move(pp));
  }
}

void Engine::reorder_loop() {
  while (!stop_flag_.load(std::memory_order_relaxed)) {
    {
      std::unique_lock<std::mutex> lk(reord_mtx_);
      reord_cv_.wait_for(lk, std::chrono::milliseconds(10));
    }
    bool all_done = det_done_.load();
    if (all_done) {
      std::lock_guard<std::mutex> lk1(job_mtx_);
      std::lock_guard<std::mutex> lk2(reord_mtx_);
      if (!job_q_.empty() || !inflight_s0_.empty()) all_done = false;
    }
    flush_ready_packets(all_done);
    if (all_done) break;
  }
  flush_ready_packets(true);
}

}  // namespace rta
