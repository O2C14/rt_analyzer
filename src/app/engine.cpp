#include "app/engine.h"
#include "proto/bt_crypto.h"
#include "proto/bt_crc_whiten.h"
#include <algorithm>
#include <chrono>
#include <cmath>
#include <complex>
#include <cstring>

namespace rta {

Engine::Engine(const EngineConfig& cfg)
    : cfg_(cfg), ring_(26), per_worker_load_(size_t(std::max(1, cfg.num_workers))) {
  for (auto& a : per_worker_load_) a.store(0.0);
  key_store_.load_file();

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
  store_.set_fs_hz(si.fs_hz);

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

DecryptReport Engine::apply_key_to_target(const KeyEntry& key) {
  DecryptReport rep;
  if (!key.enabled || key.key_bytes.empty()) {
    rep.note = "Key disabled or empty";
    return rep;
  }

  // Snapshot all packets currently in store
  std::vector<Packet> snapshot;
  store_.with_read_lock([&](const std::vector<PacketEntry>& pkts) {
    snapshot.reserve(pkts.size());
    for (const auto& e : pkts) snapshot.push_back(e.pkt);
  });

  if (key.type == KeyType::BleLtk || key.type == KeyType::BleSkIv) {
    if (key.key_bytes.size() != 16) {
      rep.note = "BLE key must be 16 bytes (32 hex chars)";
      return rep;
    }
    // Per-AA direction packet counters
    std::map<uint32_t, std::pair<uint64_t, uint64_t>> ctrs;
    std::map<uint32_t, uint32_t> aa_crc_init;
    for (const auto& li : links()) {
      if (li.kind == PktKind::LE) aa_crc_init[li.aa] = li.crc_init;
    }

    for (auto pkt : snapshot) {
      if (pkt.kind != PktKind::LE || pkt.aa == uint32_t(kBleAdvAA)) continue;
      if (!KeyStore::target_matches_le(key.target, pkt.aa, pkt.src, pkt.dst)) continue;
      if (pkt.bytes.size() < 4 + 2 + 5 + 3) continue;  // AA(4)+HDR(2)+min5B(1+4MIC)+CRC(3)
      uint8_t hdr0 = pkt.bytes[4];
      uint8_t plen = pkt.bytes[5];
      if (plen < 5) continue;
      if (pkt.enc_state == EncState::Decrypted) continue;
      rep.matched++;

      std::array<uint8_t, 16> sk_be{};
      std::array<uint8_t, 8> iv_ota{};
      if (key.type == KeyType::BleSkIv) {
        if (key.iv_bytes.size() != 8) {
          rep.note = "BLE_SK_IV requires 8-byte IV (16 hex chars)";
          return rep;
        }
        std::memcpy(sk_be.data(), key.key_bytes.data(), 16);
        std::memcpy(iv_ota.data(), key.iv_bytes.data(), 8);
      } else {
        std::array<uint8_t, 16> skd{};
        if (!proto_ || !proto_->get_le_enc_params(pkt.aa, skd, iv_ota)) {
          rep.failed++;
          continue;
        }
        sk_be = ble_derive_sk(key.key_bytes.data(), skd.data());
      }

      const uint8_t* cipher = !pkt.raw_cipher.empty() ? pkt.raw_cipher.data() : (pkt.bytes.data() + 6);
      size_t cipher_len = !pkt.raw_cipher.empty() ? pkt.raw_cipher.size() : size_t(plen);
      if (cipher_len < 5 || (pkt.raw_cipher.empty() && 6 + cipher_len > pkt.bytes.size())) {
        rep.failed++;
        continue;
      }

      auto& cpair = ctrs[pkt.aa];
      std::vector<uint8_t> pt;
      bool ok = false;
      for (int dtry = 0; dtry < 2 && !ok; ++dtry) {
        bool dir_c2p = (dtry == 0);
        uint64_t base_ctr = dir_c2p ? cpair.first : cpair.second;
        for (uint64_t off = 0; off <= 32; ++off) {
          if (ble_ccm_decrypt(sk_be.data(), iv_ota.data(), base_ctr + off, dir_c2p, hdr0,
                              cipher, cipher_len, pt)) {
            if (dir_c2p) cpair.first = base_ctr + off + 1;
            else         cpair.second = base_ctr + off + 1;
            pkt.direction = dir_c2p ? 1 : 2;
            ok = true;
            break;
          }
        }
      }

      if (!ok) {
        rep.failed++;
        continue;
      }

      // Rebuild decrypted BLE PDU + valid CRC-24 + DLT 256 with decrypted & MIC-valid flags
      std::vector<uint8_t> dec_pdu;
      dec_pdu.reserve(2 + pt.size() + 3);
      dec_pdu.push_back(hdr0);
      dec_pdu.push_back(uint8_t(pt.size()));
      dec_pdu.insert(dec_pdu.end(), pt.begin(), pt.end());
      uint32_t ci = aa_crc_init.count(pkt.aa) ? aa_crc_init[pkt.aa] : 0x555555u;
      auto crc = ble_crc24_bytes(dec_pdu.data(), dec_pdu.size(), ci);
      dec_pdu.push_back(crc[0]);
      dec_pdu.push_back(crc[1]);
      dec_pdu.push_back(crc[2]);

      pkt.enc_state = EncState::Decrypted;
      pkt.crc_ok = true;
      pkt.status = PktStatus::Ok;
      pkt.bytes.clear();
      for (int i = 0; i < 4; ++i) pkt.bytes.push_back(uint8_t((pkt.aa >> (8 * i)) & 0xFFu));
      pkt.bytes.insert(pkt.bytes.end(), dec_pdu.begin(), dec_pdu.end());

      char sbuf[112];
      std::snprintf(sbuf, sizeof(sbuf), "%s len=%zu [Dec]", pkt.type_name.c_str(), pt.size());
      pkt.summary = sbuf;
      pkt.pcap_data = build_dlt256(pkt.rf_ch, pkt.rssi_dbm, pkt.phy, pkt.aa, 0,
                                   dec_pdu, true, true, /*decrypted=*/true, /*mic_ok=*/true);
      if (store_.update_packet(pkt.id, pkt)) {
        rep.decrypted++;
        if (ws_) {
          ws_->submit(pkt);
          rep.redissected++;
        }
      }
    }
  } else if (key.type == KeyType::BredrE0Kc || key.type == KeyType::BredrAesCcm || key.type == KeyType::BredrLinkKey) {
    for (auto pkt : snapshot) {
      if (pkt.kind != PktKind::BREDR) continue;
      if (!KeyStore::target_matches_bredr(key.target, pkt.lap, pkt.src, pkt.dst)) continue;
      if (pkt.raw_cipher.empty() || pkt.uap < 0) continue;
      if (pkt.enc_state == EncState::Decrypted) continue;
      rep.matched++;

      bool ok = false;
      std::vector<uint8_t> pt;
      if (key.type == KeyType::BredrE0Kc) {
        uint8_t bd[6] = {};
        if (key.bd_addr.size() == 6) {
          for (int i = 0; i < 6; ++i) bd[i] = key.bd_addr[5 - i];  // MSB-first hex -> LSB-first BD_ADDR
        } else {
          bd[0] = uint8_t(pkt.lap & 0xFF);
          bd[1] = uint8_t((pkt.lap >> 8) & 0xFF);
          bd[2] = uint8_t((pkt.lap >> 16) & 0xFF);
          bd[3] = uint8_t(pkt.uap & 0xFF);
        }
        uint32_t clk26 = (pkt.clk6 >= 0) ? uint32_t(pkt.clk6 & 0x3F) : 0u;
        bredr_e0_crypt(key.key_bytes.data(), key.key_bytes.size(), bd, clk26,
                       pkt.raw_cipher.data(), pkt.raw_cipher.size(), pt);
        // Verify Classic payload CRC-16 against reconstructed header + decrypted payload
        if (pkt.bytes.size() >= 7) {
          std::vector<uint8_t> bb_try;
          size_t hsz = (pkt.bytes.size() >= 3 + 2 + pt.size() + 2) ? 2 : 1;
          bb_try.insert(bb_try.end(), pkt.bytes.begin() + 3, pkt.bytes.begin() + 3 + ptrdiff_t(hsz));
          bb_try.insert(bb_try.end(), pt.begin(), pt.end());
          auto cc = bt_compute_crc16(bb_try.data(), bb_try.size(), uint8_t(pkt.uap));
          size_t crc_off = 3 + hsz + pt.size();
          if (crc_off + 2 <= pkt.bytes.size() &&
              cc[0] == pkt.bytes[crc_off] && cc[1] == pkt.bytes[crc_off + 1]) {
            ok = true;
          }
        }
      } else if (key.type == KeyType::BredrAesCcm && key.key_bytes.size() == 16 &&
                 key.iv_bytes.size() == 13 && pkt.raw_cipher.size() >= 5) {
        ok = bredr_ccm_decrypt(key.key_bytes.data(), key.iv_bytes.data(),
                               uint8_t(pkt.llid & 0x03u),
                               pkt.raw_cipher.data(), pkt.raw_cipher.size(), pt);
      } else if (key.type == KeyType::BredrLinkKey && key.key_bytes.size() == 16 &&
                 pkt.raw_cipher.size() >= 5) {
        std::array<uint8_t, 16> au_m{}, au_s{}, en_r{};
        if (proto_ && proto_->get_bredr_enc_params(pkt.lap, au_m, au_s, en_r)) {
          uint8_t a1[6] = {}, a2[6] = {};
          if (key.bd_addr.size() == 6) std::memcpy(a2, key.bd_addr.data(), 6);
          // Try both normal and byte-reversed LinkKey (Android bt_config.conf endianness)
          for (int rev = 0; rev < 2 && !ok; ++rev) {
            uint8_t lk[16];
            for (int i = 0; i < 16; ++i) lk[i] = key.key_bytes[size_t(rev ? (15 - i) : i)];
            uint8_t s1[4], s2[4], aco[8];
            bredr_sc_h5(lk, au_m.data(), au_s.data(), s1, s2, aco);
            auto kc = bredr_sc_h3(lk, a1, a2, aco);
            uint8_t nonce[13] = {};
            std::memcpy(nonce + 5, en_r.data(), 8);
            ok = bredr_ccm_decrypt(kc.data(), nonce, uint8_t(pkt.llid & 0x03u),
                                   pkt.raw_cipher.data(), pkt.raw_cipher.size(), pt);
          }
        }
      }

      if (!ok) {
        rep.failed++;
        continue;
      }

      // Rebuild bb_payload = [pay_hdr(1 or 2B), pt, crc16(2B)]
      size_t hsz = (pkt.bytes.size() >= 3 + 2 + pt.size() + 2) ? 2 : 1;
      std::vector<uint8_t> bb_pay;
      bb_pay.insert(bb_pay.end(), pkt.bytes.begin() + 3, pkt.bytes.begin() + 3 + ptrdiff_t(hsz));
      bb_pay.insert(bb_pay.end(), pt.begin(), pt.end());
      auto cc = bt_compute_crc16(bb_pay.data(), bb_pay.size(), uint8_t(pkt.uap));
      bb_pay.push_back(cc[0]);
      bb_pay.push_back(cc[1]);

      pkt.enc_state = EncState::Decrypted;
      pkt.crc_ok = true;
      pkt.status = PktStatus::Ok;
      pkt.bytes.resize(3);
      pkt.bytes.insert(pkt.bytes.end(), bb_pay.begin(), bb_pay.end());
      char sbuf[112];
      std::snprintf(sbuf, sizeof(sbuf), "%s LT=%d len=%zu [Dec]",
                    pkt.type_name.c_str(), pkt.lt_addr, pt.size());
      pkt.summary = sbuf;
      pkt.pcap_data = build_dlt255(pkt.rf_ch, pkt.rssi_dbm, pkt.phy, pkt.lap, pkt.uap,
                                   pkt.bt_hdr18, true, pkt.bt_hec_ok, true, true,
                                   true, 0, bb_pay, /*payload_plaintext=*/true,
                                   /*mic_ok=*/(key.type == KeyType::BredrAesCcm));
      if (store_.update_packet(pkt.id, pkt)) {
        rep.decrypted++;
        if (ws_) {
          ws_->submit(pkt);
          rep.redissected++;
        }
      }
    }
  }

  char nbuf[128];
  std::snprintf(nbuf, sizeof(nbuf), "Matched %d, Decrypted %d, Failed %d, Re-dissected %d",
                rep.matched, rep.decrypted, rep.failed, rep.redissected);
  rep.note = nbuf;
  return rep;
}

DecryptReport Engine::apply_all_keys() {
  DecryptReport total;
  for (const auto& k : key_store_.entries()) {
    if (!k.enabled) continue;
    auto r = apply_key_to_target(k);
    total.matched += r.matched;
    total.decrypted += r.decrypted;
    total.failed += r.failed;
    total.redissected += r.redissected;
  }
  char nbuf[128];
  std::snprintf(nbuf, sizeof(nbuf), "All keys: Matched %d, Decrypted %d, Failed %d, Re-dissected %d",
                total.matched, total.decrypted, total.failed, total.redissected);
  total.note = nbuf;
  return total;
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

    if (n > 0 && n <= 600000) {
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
