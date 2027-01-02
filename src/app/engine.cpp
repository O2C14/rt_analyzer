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
  // Seed known BR/EDR LAPs from saved KeyStore entries (enables QHS CRC-32 preload on QHS-only links)
  for (const auto& k : key_store_.entries()) {
    if (!k.enabled) continue;
    if (k.type != KeyType::BredrLinkKey && k.type != KeyType::BredrAesCcm && k.type != KeyType::BredrE0Kc) continue;
    std::vector<uint8_t> b;
    if (hex_to_bytes(k.target, b)) {
      if (b.size() == 6) {
        uint32_t lap = (uint32_t(b[3]) << 16) | (uint32_t(b[4]) << 8) | uint32_t(b[5]);
        proto_->add_bredr_lap(lap, int(b[2]));
      } else if (b.size() == 3) {
        uint32_t lap = (uint32_t(b[0]) << 16) | (uint32_t(b[1]) << 8) | uint32_t(b[2]);
        proto_->add_bredr_lap(lap, -1);
      }
    }
    if (k.bd_addr.size() == 6) {
      uint32_t lap = (uint32_t(k.bd_addr[3]) << 16) | (uint32_t(k.bd_addr[4]) << 8) | uint32_t(k.bd_addr[5]);
      proto_->add_bredr_lap(lap, int(k.bd_addr[2]));
    }
  }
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
  // Seed known BR/EDR LAPs from saved KeyStore entries (enables QHS CRC-32 preload on QHS-only links)
  for (const auto& k : key_store_.entries()) {
    if (!k.enabled) continue;
    if (k.type != KeyType::BredrLinkKey && k.type != KeyType::BredrAesCcm && k.type != KeyType::BredrE0Kc) continue;
    std::vector<uint8_t> b;
    if (hex_to_bytes(k.target, b)) {
      if (b.size() == 6) {
        uint32_t lap = (uint32_t(b[3]) << 16) | (uint32_t(b[4]) << 8) | uint32_t(b[5]);
        proto_->add_bredr_lap(lap, int(b[2]));
      } else if (b.size() == 3) {
        uint32_t lap = (uint32_t(b[0]) << 16) | (uint32_t(b[1]) << 8) | uint32_t(b[2]);
        proto_->add_bredr_lap(lap, -1);
      }
    }
  }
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
    // Per-AA direction packet counters & pinned winning SK
    std::map<uint32_t, std::pair<uint64_t, uint64_t>> ctrs;
    std::map<uint32_t, std::array<uint8_t, 16>> pinned_sk;
    std::map<uint32_t, uint32_t> aa_crc_init;
    for (const auto& li : links()) {
      if (li.kind == PktKind::LE) aa_crc_init[li.aa] = li.crc_init;
    }

    for (auto pkt : snapshot) {
      if (pkt.kind != PktKind::LE || pkt.aa == uint32_t(kBleAdvAA)) continue;
      bool blind_addr = pkt.src.empty() && pkt.dst.empty();
      if (!blind_addr && !KeyStore::target_matches_le(key.target, pkt.aa, pkt.src, pkt.dst)) continue;
      if (pkt.bytes.size() < 4 + 2 + 5 + 3) continue;  // AA(4)+HDR(2)+min5B(1+4MIC)+CRC(3)
      uint8_t hdr0 = pkt.bytes[4];
      uint8_t plen = pkt.bytes[5];
      if (plen < 5) continue;
      if (pkt.enc_state == EncState::Decrypted) continue;
      if (pkt.enc_state == EncState::Plaintext) continue;
      rep.matched++;

      std::vector<std::array<uint8_t, 16>> sk_cands;
      std::array<uint8_t, 8> iv_ota{};
      if (key.type == KeyType::BleSkIv) {
        if (key.iv_bytes.size() != 8) {
          rep.note = "BLE_SK_IV requires 8-byte IV (16 hex chars)";
          return rep;
        }
        std::array<uint8_t, 16> s{};
        std::memcpy(s.data(), key.key_bytes.data(), 16);
        std::memcpy(iv_ota.data(), key.iv_bytes.data(), 8);
        sk_cands.push_back(s);
      } else {
        std::array<uint8_t, 16> skd{};
        if (!proto_ || !proto_->get_le_enc_params(pkt.aa, skd, iv_ota)) {
          rep.failed++;
          continue;
        }
        auto pit = pinned_sk.find(pkt.aa);
        if (pit != pinned_sk.end()) {
          sk_cands.push_back(pit->second);
        } else {
          // 1. Standard MSB-first LTK
          sk_cands.push_back(ble_derive_sk(key.key_bytes.data(), skd.data()));
          // 2. Reversed-byte LTK fallback
          uint8_t rev_ltk[16];
          for (int i = 0; i < 16; ++i) rev_ltk[i] = key.key_bytes[size_t(15 - i)];
          sk_cands.push_back(ble_derive_sk(rev_ltk, skd.data()));
          // 3. BLE Legacy Just Works STK (TK=0) if SMP Pairing Randoms were captured and EDIV/Rand == 0
          std::array<uint8_t, 16> r1{}, r2{};
          std::array<uint8_t, 8> erand{};
          uint16_t ediv = 0;
          if (proto_->get_le_smp_rands(pkt.aa, r1, r2, ediv, erand)) {
            bool zero_rand = true;
            for (uint8_t b : erand) if (b != 0) zero_rand = false;
            if (ediv == 0 && zero_rand) {
              uint8_t tk0[16] = {};
              auto stk1 = ble_legacy_derive_stk(tk0, r1.data(), r2.data());
              auto stk2 = ble_legacy_derive_stk(tk0, r2.data(), r1.data());
              sk_cands.push_back(ble_derive_sk(stk1.data(), skd.data()));
              sk_cands.push_back(ble_derive_sk(stk2.data(), skd.data()));
            }
          }
        }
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
      for (const auto& sk_be : sk_cands) {
        for (int dtry = 0; dtry < 2 && !ok; ++dtry) {
          bool dir_c2p = (dtry == 0);
          uint64_t base_ctr = dir_c2p ? cpair.first : cpair.second;
          uint64_t lo = (base_ctr > 0) ? (base_ctr - 1) : 0;
          uint64_t hi = base_ctr + 256;
          for (uint64_t try_ctr = lo; try_ctr <= hi; ++try_ctr) {
            if (ble_ccm_decrypt(sk_be.data(), iv_ota.data(), try_ctr, dir_c2p, hdr0,
                                cipher, cipher_len, pt)) {
              if (dir_c2p) cpair.first = std::max(cpair.first, try_ctr + 1);
              else         cpair.second = std::max(cpair.second, try_ctr + 1);
              pinned_sk[pkt.aa] = sk_be;
              pkt.direction = dir_c2p ? 1 : 2;
              ok = true;
              break;
            }
          }
        }
        if (ok) break;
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
    struct BredrScSession {
      bool tried = false;
      std::vector<std::pair<std::array<uint8_t, 16>, std::array<uint8_t, 8>>> cands;
      int pinned_idx = -1;
      uint64_t cnt[2] = {0, 0};
    };
    std::unordered_map<uint32_t, BredrScSession> sc_sessions;
    struct BredrE0Session {
      bool tried = false;
      std::array<uint8_t, 6> master_bd_le{};
      std::vector<std::array<uint8_t, 16>> kc_prime_cands;
      std::vector<int> cand_hits;
      int pinned_idx = -1;
      int clk_off = 0;
    };
    std::unordered_map<uint32_t, BredrE0Session> e0_sessions;

    auto parse_mac6 = [](const std::string& s, std::array<uint8_t, 6>& out) -> bool {
      std::vector<uint8_t> v;
      if (!hex_to_bytes(s, v) || v.size() != 6) return false;
      std::memcpy(out.data(), v.data(), 6);
      return true;
    };

    // Collect candidate 6-byte BD_ADDRs (MSB-first) for BR/EDR SC (A_C, A_P) resolution
    std::vector<std::array<uint8_t, 6>> known_macs;
    auto push_mac_unique = [&](const std::array<uint8_t, 6>& m) {
      for (const auto& e : known_macs) if (e == m) return;
      known_macs.push_back(m);
    };
    {
      std::array<uint8_t, 6> m{};
      if (parse_mac6(key.target, m)) push_mac_unique(m);
      if (key.bd_addr.size() == 6) {
        std::memcpy(m.data(), key.bd_addr.data(), 6);
        push_mac_unique(m);
      }
      for (const auto& other : key_store_.entries()) {
        if (!other.enabled || other.type != KeyType::BredrLinkKey) continue;
        if (other.key_bytes != key.key_bytes) continue;
        if (parse_mac6(other.target, m)) push_mac_unique(m);
        if (other.bd_addr.size() == 6) {
          std::memcpy(m.data(), other.bd_addr.data(), 6);
          push_mac_unique(m);
        }
      }
      if (proto_) {
        for (const auto& dev : proto_->devices()) {
          if (parse_mac6(dev.addr, m)) push_mac_unique(m);
        }
      }
    }

    auto derive_sc_session = [&](uint32_t lap, BredrScSession& sess) {
      if (sess.tried) return;
      sess.tried = true;
      auto push_sc_unique = [&](const std::array<uint8_t, 16>& kc, const std::array<uint8_t, 8>& iv) {
        for (const auto& x : sess.cands) if (x.first == kc && x.second == iv) return;
        sess.cands.emplace_back(kc, iv);
      };
      if (key.type == KeyType::BredrAesCcm && key.key_bytes.size() == 16 && key.iv_bytes.size() == 8) {
        std::array<uint8_t, 16> kc{};
        std::array<uint8_t, 8> iv{};
        std::memcpy(kc.data(), key.key_bytes.data(), 16);
        std::memcpy(iv.data(), key.iv_bytes.data(), 8);
        push_sc_unique(kc, iv);
        return;
      }
      if (key.type != KeyType::BredrLinkKey || key.key_bytes.size() != 16 || !proto_) return;
      ProtocolLayer::BredrEncParams params;
      if (!proto_->get_bredr_enc_params(lap, params) || !params.has_au_1 || !params.has_au_2) return;

      // Identify A_C (matching lap) and candidate peer A_P addresses
      std::vector<std::array<uint8_t, 6>> c_list, p_list;
      for (const auto& m : known_macs) {
        uint32_t mlap = (uint32_t(m[3]) << 16) | (uint32_t(m[4]) << 8) | uint32_t(m[5]);
        if (mlap == (lap & 0xFFFFFFu)) c_list.push_back(m);
        else p_list.push_back(m);
      }
      if (c_list.empty() || p_list.empty()) return;

      std::vector<std::pair<std::array<uint8_t, 16>, std::array<uint8_t, 8>>> fallback;
      for (const auto& ac : c_list) {
        for (const auto& ap : p_list) {
          for (int rev = 0; rev < 2; ++rev) {
            uint8_t lk[16];
            for (int i = 0; i < 16; ++i) lk[i] = key.key_bytes[size_t(rev ? (15 - i) : i)];
            for (int rord = 0; rord < 2; ++rord) {
              const uint8_t* rc = (rord == 0) ? params.au_rand_1.data() : params.au_rand_2.data();
              const uint8_t* rp = (rord == 0) ? params.au_rand_2.data() : params.au_rand_1.data();
              uint8_t sc_ota[4], sp_ota[4], aco_be[8], iv_le[8], kc_be[16];
              bredr_sc_derive_kc(lk, ac.data(), ap.data(), rc, rp, sc_ota, sp_ota, aco_be, iv_le, kc_be);
              bool sres_ok = false;
              for (int si = 0; si < params.sres_count; ++si) {
                if (std::memcmp(params.sres_ota[size_t(si)].data(), sc_ota, 4) == 0 ||
                    std::memcmp(params.sres_ota[size_t(si)].data(), sp_ota, 4) == 0) {
                  sres_ok = true;
                  break;
                }
              }
              std::array<uint8_t, 16> kc_arr{};
              std::array<uint8_t, 8> iv_arr{};
              std::memcpy(kc_arr.data(), kc_be, 16);
              std::memcpy(iv_arr.data(), iv_le, 8);
              if (sres_ok) push_sc_unique(kc_arr, iv_arr);
              else fallback.emplace_back(kc_arr, iv_arr);
            }
          }
        }
      }
      if (sess.cands.empty()) {
        for (const auto& f : fallback) push_sc_unique(f.first, f.second);
      }
    };

    auto derive_e0_session = [&](uint32_t lap, int uap, BredrE0Session& e0) {
      if (e0.tried) return;
      e0.tried = true;
      e0.master_bd_le = {uint8_t(lap & 0xFF), uint8_t((lap >> 8) & 0xFF),
                         uint8_t((lap >> 16) & 0xFF), uint8_t(uap & 0xFF), 0, 0};
      for (const auto& m : known_macs) {
        uint32_t mlap = (uint32_t(m[3]) << 16) | (uint32_t(m[4]) << 8) | uint32_t(m[5]);
        if (mlap == (lap & 0xFFFFFFu)) {
          for (int i = 0; i < 6; ++i) e0.master_bd_le[size_t(i)] = m[size_t(5 - i)];
          break;
        }
      }
      if (key.type == KeyType::BredrE0Kc) {
        std::array<uint8_t, 16> kc{};
        size_t n = std::min<size_t>(key.key_bytes.size(), 16);
        std::memcpy(kc.data(), key.key_bytes.data(), n);
        e0.kc_prime_cands.push_back(kc);
        return;
      }
      if (key.type != KeyType::BredrLinkKey || key.key_bytes.size() != 16 || !proto_) return;
      ProtocolLayer::BredrEncParams params;
      if (!proto_->get_bredr_enc_params(lap, params) || !params.has_en_rand || !params.has_au_1) return;

      auto push_kc_unique = [&](const std::array<uint8_t, 16>& kcp) {
        for (const auto& x : e0.kc_prime_cands) if (x == kcp) return;
        e0.kc_prime_cands.push_back(kcp);
      };

      std::vector<std::array<uint8_t, 16>> au_list;
      au_list.push_back(params.au_rand_1);
      if (params.has_au_2) au_list.push_back(params.au_rand_2);

      auto add_from_e1 = [&](const uint8_t lk[16], const uint8_t aco[12]) {
        for (int erev = 0; erev < 2; ++erev) {
          uint8_t enr[16];
          for (int i = 0; i < 16; ++i) enr[i] = params.en_rand[size_t(erev ? (15 - i) : i)];
          for (int arev = 0; arev < 2; ++arev) {
            uint8_t aco_try[12];
            for (int i = 0; i < 12; ++i) aco_try[i] = aco[size_t(arev ? (11 - i) : i)];
            uint8_t kc[16], kcp[16];
            bredr_e3(lk, enr, aco_try, kc);
            bredr_kc_to_kc_prime(kc, params.key_size, kcp);
            std::array<uint8_t, 16> a{};
            std::memcpy(a.data(), kcp, 16);
            push_kc_unique(a);
            std::array<uint8_t, 16> ar{};
            for (int i = 0; i < 16; ++i) ar[size_t(i)] = kcp[15 - i];
            push_kc_unique(ar);
          }
        }
      };

      std::vector<std::array<uint8_t, 6>> mac_cands = known_macs;
      if (mac_cands.empty()) {
        mac_cands.push_back({0, 0, uint8_t(uap & 0xFF),
                             uint8_t((lap >> 16) & 0xFF), uint8_t((lap >> 8) & 0xFF), uint8_t(lap & 0xFF)});
      }
      for (int pass = 0; pass < 2; ++pass) {
        if (pass == 1 && !e0.kc_prime_cands.empty()) break;
        for (int krev = 0; krev < 2; ++krev) {
          uint8_t lk[16];
          for (int i = 0; i < 16; ++i) lk[i] = key.key_bytes[size_t(krev ? (15 - i) : i)];
          for (const auto& au_raw : au_list) {
            for (int rrev = 0; rrev < 2; ++rrev) {
              uint8_t au[16];
              for (int i = 0; i < 16; ++i) au[i] = au_raw[size_t(rrev ? (15 - i) : i)];
              for (const auto& m : mac_cands) {
                for (int mrev = 0; mrev < 2; ++mrev) {
                  uint8_t bd[6];
                  for (int i = 0; i < 6; ++i) bd[i] = m[size_t(mrev ? (5 - i) : i)];
                  uint8_t sres[4], aco[12];
                  bredr_e1(lk, au, bd, sres, aco);
                  if (pass == 0) {
                    uint8_t sres_rev[4] = {sres[3], sres[2], sres[1], sres[0]};
                    bool matched = false;
                    for (int si = 0; si < params.sres_count; ++si) {
                      if (std::memcmp(params.sres_ota[size_t(si)].data(), sres, 4) == 0 ||
                          std::memcmp(params.sres_ota[size_t(si)].data(), sres_rev, 4) == 0) {
                        matched = true;
                        break;
                      }
                    }
                    if (matched) add_from_e1(lk, aco);
                  } else {
                    add_from_e1(lk, aco);
                  }
                }
              }
            }
          }
        }
      }
    };

    for (auto pkt : snapshot) {
      if (pkt.kind != PktKind::BREDR) continue;
      bool match_bd = false;
      if (key.bd_addr.size() == 6) {
        uint32_t blap = (uint32_t(key.bd_addr[3]) << 16) | (uint32_t(key.bd_addr[4]) << 8) | uint32_t(key.bd_addr[5]);
        if (blap == (pkt.lap & 0xFFFFFFu)) match_bd = true;
      }
      if (!match_bd && !KeyStore::target_matches_bredr(key.target, pkt.lap, pkt.src, pkt.dst)) continue;
      if (pkt.raw_cipher.empty() || pkt.uap < 0) continue;
      if (pkt.enc_state == EncState::Decrypted) continue;
      rep.matched++;

      bool ok = false;
      bool mic_ok = false;
      std::vector<uint8_t> pt;
      uint8_t lt_addr = static_cast<uint8_t>(pkt.bt_hdr18 & 0x07u);
      uint8_t ptype   = static_cast<uint8_t>((pkt.bt_hdr18 >> 3) & 0x0Fu);
      uint8_t llid    = static_cast<uint8_t>(pkt.llid & 0x03u);
      bool is_edr = (pkt.phy == Phy::EDR2M || pkt.phy == Phy::EDR3M);
      size_t hsz = (is_edr || ptype == 0xA || ptype == 0xB || ptype == 0xE || ptype == 0xF) ? 2 : 1;

      if (key.type == KeyType::BredrAesCcm && key.key_bytes.size() == 16 &&
          key.iv_bytes.size() == 13 && pkt.raw_cipher.size() >= 4) {
        ok = bredr_ccm_decrypt_nonce(key.key_bytes.data(), key.iv_bytes.data(),
                                     lt_addr, ptype, llid,
                                     pkt.raw_cipher.data(), pkt.raw_cipher.size(), pt);
        mic_ok = ok;
      } else if ((key.type == KeyType::BredrLinkKey ||
                  (key.type == KeyType::BredrAesCcm && key.iv_bytes.size() == 8)) &&
                 key.key_bytes.size() == 16 && pkt.raw_cipher.size() >= 4 && pkt.crc_ok) {
        auto& sess = sc_sessions[pkt.lap & 0xFFFFFFu];
        derive_sc_session(pkt.lap, sess);
        if (!sess.cands.empty()) {
          int ci_lo = (sess.pinned_idx >= 0) ? sess.pinned_idx : 0;
          int ci_hi = (sess.pinned_idx >= 0) ? sess.pinned_idx : int(sess.cands.size()) - 1;
          for (int ci = ci_lo; ci <= ci_hi && !ok; ++ci) {
            const auto& cand = sess.cands[size_t(ci)];
            for (int d = 0; d < 2 && !ok; ++d) {
              uint64_t lo = (sess.cnt[d] >= 2) ? (sess.cnt[d] - 2) : 0;
              uint64_t hi = sess.cnt[d] + 256;
              for (uint64_t c = lo; c <= hi; ++c) {
                if (bredr_ccm_decrypt(cand.first.data(), cand.second.data(), c, (d == 1),
                                      lt_addr, ptype, llid,
                                      pkt.raw_cipher.data(), pkt.raw_cipher.size(), pt)) {
                  sess.cnt[d] = std::max(sess.cnt[d], c + 1);
                  sess.pinned_idx = ci;
                  ok = true;
                  mic_ok = true;
                  break;
                }
              }
            }
          }
        }
      }

      // Legacy E0 decryption: Core Spec Vol 2 Part B 搂6.6 encrypts [Payload Header || Payload Body || CRC-16]
      bool e0_full_bb = false;
      std::vector<uint8_t> bb_pay_e0;
      if (!ok && pkt.enc_state == EncState::Encrypted &&
          (key.type == KeyType::BredrE0Kc || key.type == KeyType::BredrLinkKey) &&
          !pkt.crc_ok && pkt.raw_cipher.size() >= hsz + 2) {
        auto& e0 = e0_sessions[pkt.lap & 0xFFFFFFu];
        derive_e0_session(pkt.lap, pkt.uap, e0);
        if (e0.cand_hits.size() < e0.kc_prime_cands.size()) {
          e0.cand_hits.resize(e0.kc_prime_cands.size(), 0);
        }
        if (!e0.kc_prime_cands.empty()) {
          uint32_t base_clk = (pkt.clk26 >= 0) ? uint32_t(pkt.clk26)
                                               : ((pkt.clk6 >= 0) ? uint32_t(pkt.clk6 & 0x3F) : 0u);
          static const int kClkOffs[] = {0, 64, -64, 128, -128, 192, -192, 256, -256, 1, -1, 2, -2, 3, -3, 4, -4};
          std::vector<int> idx_list;
          if (e0.pinned_idx >= 0) idx_list.push_back(e0.pinned_idx);
          else for (int i = 0; i < int(e0.kc_prime_cands.size()); ++i) idx_list.push_back(i);

          std::vector<uint8_t> dec_all;
          for (int ci : idx_list) {
            const auto& kcp = e0.kc_prime_cands[size_t(ci)];
            for (int off_i = 0; off_i < int(sizeof(kClkOffs) / sizeof(kClkOffs[0])); ++off_i) {
              int off = (off_i == 0) ? e0.clk_off : kClkOffs[off_i];
              uint32_t clk_try = uint32_t((int64_t(base_clk) + off) & 0x3FFFFFFLL);
              bredr_e0_crypt(kcp.data(), 16, e0.master_bd_le.data(), clk_try,
                             pkt.raw_cipher.data(), pkt.raw_cipher.size(), dec_all);
              uint8_t dec_llid = dec_all[0] & 0x03u;
              int dec_plen = (hsz == 2)
                  ? int((dec_all[0] >> 3) | ((dec_all[1] & 0x1Fu) << 5))
                  : int(dec_all[0] >> 3);
              if (dec_llid == 0 || dec_plen < 1 || dec_plen > 1021) continue;
              if (hsz + size_t(dec_plen) + 2 > dec_all.size()) continue;
              auto cc = bt_compute_crc16(dec_all.data(), hsz + size_t(dec_plen), uint8_t(pkt.uap));
              if (cc[0] == dec_all[hsz + size_t(dec_plen)] &&
                  cc[1] == dec_all[hsz + size_t(dec_plen) + 1]) {
                bb_pay_e0.assign(dec_all.begin(), dec_all.begin() + ptrdiff_t(hsz + size_t(dec_plen) + 2));
                pt.assign(dec_all.begin() + ptrdiff_t(hsz), dec_all.begin() + ptrdiff_t(hsz + size_t(dec_plen)));
                pkt.llid = dec_llid;
                if (++e0.cand_hits[size_t(ci)] >= 3) e0.pinned_idx = ci;
                e0.clk_off = off;
                e0_full_bb = true;
                ok = true;
                break;
              }
            }
            if (ok) break;
          }
        }
      }

      if (!ok) {
        rep.failed++;
        continue;
      }

      // Rebuild bb_payload = [pay_hdr(1 or 2B), pt, crc16(2B)]
      std::vector<uint8_t> bb_pay;
      if (e0_full_bb) {
        bb_pay = std::move(bb_pay_e0);
      } else {
        if (pkt.bytes.size() < 3 + hsz) {
          rep.failed++;
          continue;
        }
        bb_pay.insert(bb_pay.end(), pkt.bytes.begin() + 3, pkt.bytes.begin() + 3 + ptrdiff_t(hsz));
        bb_pay.insert(bb_pay.end(), pt.begin(), pt.end());
        auto cc = bt_compute_crc16(bb_pay.data(), bb_pay.size(), uint8_t(pkt.uap));
        bb_pay.push_back(cc[0]);
        bb_pay.push_back(cc[1]);
      }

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
                                   /*mic_ok=*/mic_ok);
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
  // Auto-attempt BLE Legacy Just Works (STK with TK=0) for any link with captured SMP Randoms & EDIV=0,Rand=0
  if (proto_) {
    bool need_jw = false;
    for (const auto& li : links()) {
      if (li.kind != PktKind::LE || !li.has_enc_params) continue;
      std::array<uint8_t, 16> r1{}, r2{};
      std::array<uint8_t, 8> erand{};
      uint16_t ediv = 0;
      if (proto_->get_le_smp_rands(li.aa, r1, r2, ediv, erand) && ediv == 0) {
        bool zero_rand = true;
        for (uint8_t b : erand) if (b != 0) zero_rand = false;
        if (zero_rand) { need_jw = true; break; }
      }
    }
    if (need_jw) {
      KeyEntry jw;
      jw.label = "BLE Legacy Just Works (TK=0)";
      jw.type = KeyType::BleLtk;
      jw.target = "*";
      jw.key_bytes.assign(16, 0);
      jw.enabled = true;
      auto r = apply_key_to_target(jw);
      total.matched += r.matched;
      total.decrypted += r.decrypted;
      total.failed += r.failed;
      total.redissected += r.redissected;
    }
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
