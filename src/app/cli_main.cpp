#include "app/engine.h"
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <string>
#include <thread>
#include <vector>

int main(int argc, char** argv) {
  std::string replay_path;
  std::string sock_path = "/tmp/mt7927-sdr.sock";
  std::string pcapng_out;
  std::string csv_out;
  bool live = false;
  double speed = 0.0;
  double dur_s = 5.0;
  int lo_mhz = 2442;
  int msps = 80;
  int workers = 4;
  bool enable_ws = true;
  bool apply_keys = false;
  std::vector<std::string> tlv_paths;
  float snr_db = 10.0f;

  for (int i = 1; i < argc; ++i) {
    std::string a = argv[i];
    if (a == "--replay" && i + 1 < argc) replay_path = argv[++i];
    else if (a == "--live") live = true;
    else if (a == "--sock" && i + 1 < argc) sock_path = argv[++i];
    else if (a == "--lo" && i + 1 < argc) lo_mhz = std::atoi(argv[++i]);
    else if (a == "--msps" && i + 1 < argc) msps = std::atoi(argv[++i]);
    else if (a == "--dur" && i + 1 < argc) dur_s = std::atof(argv[++i]);
    else if (a == "--speed" && i + 1 < argc) speed = std::atof(argv[++i]);
    else if (a == "--workers" && i + 1 < argc) workers = std::atoi(argv[++i]);
    else if (a == "--snr" && i + 1 < argc) snr_db = float(std::atof(argv[++i]));
    else if (a == "--no-ws") enable_ws = false;
    else if (a == "--apply-keys") apply_keys = true;
    else if (a == "--tlv" && i + 1 < argc) tlv_paths.push_back(argv[++i]);
    else if (a == "--pcapng" && i + 1 < argc) pcapng_out = argv[++i];
    else if (a == "--csv" && i + 1 < argc) csv_out = argv[++i];
  }

  if (!live && replay_path.empty()) {
    std::fprintf(stderr, "Usage: %s [--live --dur S | --replay FILE --speed X] [--pcapng OUT] [--no-ws]\n", argv[0]);
    return 1;
  }

  rta::EngineConfig cfg;
  cfg.num_workers = workers;
  cfg.enable_wireshark = enable_ws;
  cfg.det.snr_thresh_db = snr_db;
  rta::Engine eng(cfg);

  for (const auto& tp : tlv_paths) {
    std::string msg;
    int n = eng.key_store().import_btstack_tlv(tp, &msg);
    if (n > 0) std::printf("[TLV ] %s (%s)\n", msg.c_str(), tp.c_str());
  }

  std::string err;
  auto t0 = std::chrono::steady_clock::now();
  bool ok = live ? eng.start_live(sock_path, lo_mhz, msps, &err)
                 : eng.start_replay(replay_path, speed, false, &err);
  if (!ok) {
    std::fprintf(stderr, "[ERROR] start failed: %s\n", err.c_str());
    return 2;
  }

  rta::EngineStats st{};
  double fs_hz = double(msps) * 1e6;
  if (live) {
    std::printf("[LIVE] Waiting for SDR stream on %s (LO=%d MHz, %d MSps)...\n",
                sock_path.c_str(), lo_mhz, msps);
    std::fflush(stdout);
    for (int w = 0; w < 200; ++w) {
      if (eng.stats().samples > 0) break;
      std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    std::printf("[LIVE] Streaming! Capturing %.2fs (WS=%s)...\n",
                dur_s, eng.wireshark_version().c_str());
    std::fflush(stdout);
    std::this_thread::sleep_for(std::chrono::milliseconds(int(dur_s * 1000.0)));
    st = eng.stats();
    fs_hz = eng.source_info().fs_hz;
    eng.stop();
  } else {
    eng.wait_until_drained(60000);
    st = eng.stats();
    fs_hz = eng.source_info().fs_hz;
  }
  if (apply_keys) {
    if (!tlv_paths.empty()) eng.key_store().clear();
    for (const auto& tp : tlv_paths) {
      std::string msg;
      int n = eng.key_store().import_btstack_tlv(tp, &msg);
      if (n > 0) std::printf("[TLV ] %s (%s)\n", msg.c_str(), tp.c_str());
    }
    auto rep = eng.apply_all_keys();
    std::printf("[KEYS] %s\n", rep.note.c_str());
    if (rep.redissected > 0) std::this_thread::sleep_for(std::chrono::milliseconds(500));
  }
  double wall_s = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
  double cap_s = double(st.samples) / std::max(1.0, fs_hz);
  std::printf("\n=== rt_analyzer_cli Summary ===\n");
  std::printf("Samples: %llu (%.2fs @ %.1f MSps) | Wall: %.3fs (%.2fx real-time)\n",
              (unsigned long long)st.samples, cap_s, fs_hz / 1e6,
              wall_s, cap_s > 0 ? wall_s / cap_s : 0.0);
  std::printf("Source:  records=%llu disc=%llu dropped=%llu\n",
              (unsigned long long)st.records, (unsigned long long)st.discontinuities,
              (unsigned long long)st.dropped_records);
  std::printf("DSP:     bursts=%llu wb=%llu overrun=%llu jobs_drop=%llu det_load=%.2f wrk_load=%.2f\n",
              (unsigned long long)st.bursts, (unsigned long long)st.bursts_wideband,
              (unsigned long long)st.bursts_overrun, (unsigned long long)st.jobs_dropped,
              st.detector_load, st.worker_load);
  std::printf("WS:      sent=%llu dissected=%llu lag=%.1fms (%s)\n",
              (unsigned long long)st.ws_sent, (unsigned long long)st.ws_dissected,
              st.ws_lag_ms, eng.wireshark_version().c_str());

  std::map<std::string, std::pair<int, int>> by_phy;
  std::map<std::string, int> by_ws_proto;
  int malformed = 0;
  eng.store().with_read_lock([&](const std::vector<rta::PacketEntry>& pkts) {
    for (const auto& e : pkts) {
      auto& pr = by_phy[rta::phy_name(e.pkt.phy)];
      pr.first++;
      if (e.pkt.crc_ok) pr.second++;
      if (e.has_ws) {
        by_ws_proto[e.ws.protocol]++;
        if (e.ws.malformed) malformed++;
      }
    }
  });

  std::printf("\nPer-PHY Breakdown (total=%zu):\n", eng.store().count());
  for (const auto& kv : by_phy) {
    double pct = 100.0 * double(kv.second.second) / std::max(1, kv.second.first);
    std::printf("  %-10s: total=%5d  OK=%5d (%5.1f%%)\n",
                kv.first.c_str(), kv.second.first, kv.second.second, pct);
  }
  if (!by_ws_proto.empty()) {
    std::printf("Wireshark Protocols (malformed=%d):", malformed);
    for (const auto& kv : by_ws_proto) std::printf(" %s=%d", kv.first.c_str(), kv.second);
    std::printf("\n");
  }

  auto links = eng.links();
  if (!links.empty()) {
    std::printf("Discovered Links (%zu):\n", links.size());
    for (const auto& l : links) {
      std::printf("  [%s] %s  phy=%s  pkts=%llu ok=%llu\n",
                  l.kind == rta::PktKind::LE ? "LE" : "BR", l.name.c_str(), l.phy.c_str(),
                  (unsigned long long)l.pkts, (unsigned long long)l.pkts_ok);
    }
  }

  if (!pcapng_out.empty()) {
    bool w = eng.store().export_pcapng(pcapng_out);
    std::printf("Export PCAPNG -> %s (%s)\n", pcapng_out.c_str(), w ? "OK" : "FAIL");
  }
  if (!csv_out.empty()) {
    bool w = eng.store().export_csv(csv_out);
    std::printf("Export CSV -> %s (%s)\n", csv_out.c_str(), w ? "OK" : "FAIL");
  }
  eng.stop();
  return 0;
}
