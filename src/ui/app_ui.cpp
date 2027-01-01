#include "ui/app_ui.h"
#include "imgui.h"
#include "imgui_internal.h"
#include <cstdio>

namespace rta::ui {

namespace {

void build_default_ellisys_layout(ImGuiID dockspace_id) {
  ImGui::DockBuilderRemoveNode(dockspace_id);
  ImGui::DockBuilderAddNode(dockspace_id, ImGuiDockNodeFlags_DockSpace);
  ImGui::DockBuilderSetNodeSize(dockspace_id, ImGui::GetMainViewport()->WorkSize);

  // Ellisys 3-tier vertical layout:
  //   Top (48%):    Left = Protocol Overview (62%), Right = Spectrum & Waterfall / PHY / Devices (38%)
  //   Middle (20%): Full-width Instant Timing View
  //   Bottom (32%): Left = Packet Details Wireshark Tree (55%), Right = Hex / ASCII / Bit Inspector (45%)
  ImGuiID top_id = 0, rest_id = 0;
  ImGui::DockBuilderSplitNode(dockspace_id, ImGuiDir_Up, 0.48f, &top_id, &rest_id);

  ImGuiID mid_id = 0, bot_id = 0;
  ImGui::DockBuilderSplitNode(rest_id, ImGuiDir_Up, 0.36f, &mid_id, &bot_id);

  ImGuiID top_left = 0, top_right = 0;
  ImGui::DockBuilderSplitNode(top_id, ImGuiDir_Left, 0.62f, &top_left, &top_right);

  ImGuiID bot_left = 0, bot_right = 0;
  ImGui::DockBuilderSplitNode(bot_id, ImGuiDir_Left, 0.54f, &bot_left, &bot_right);

  ImGui::DockBuilderDockWindow("Protocol Overview (BLE / BR-EDR)", top_left);
  ImGui::DockBuilderDockWindow("Devices, Links & Channels", top_right);
  ImGui::DockBuilderDockWindow("PHY / RF Inspector (Constellation & FM Eye)", top_right);
  ImGui::DockBuilderDockWindow("2.4 GHz Spectrum & Waterfall", top_right);
  ImGui::DockBuilderDockWindow("Instant Timing View", mid_id);
  ImGui::DockBuilderDockWindow("Packet Details (Wireshark Dissector)", bot_left);
  ImGui::DockBuilderDockWindow("Raw Hex / ASCII / Bit Inspector", bot_right);
  ImGui::DockBuilderFinish(dockspace_id);
}

void draw_top_toolbar(Engine& eng, UiState& st) {
  auto stats = eng.stats();
  bool running = eng.running();

  ImGuiWindowFlags flags = ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoSavedSettings |
                           ImGuiWindowFlags_MenuBar;
  float h = ImGui::GetFrameHeight() * 3.15f + 12.0f;
  if (ImGui::BeginViewportSideBar("##TopBar", ImGui::GetMainViewport(), ImGuiDir_Up, h, flags)) {
    // Menu bar
    if (ImGui::BeginMenuBar()) {
      ImGui::TextColored(ImVec4(0.30f, 0.85f, 1.0f, 1.0f), "MT7927 REAL-TIME BT ANALYZER");
      ImGui::TextDisabled("  |  40 MSps Wideband SDR  |  Backend: %s",
                          eng.wireshark_version().empty() ? "Wireshark" : eng.wireshark_version().c_str());
      if (!st.status_msg.empty()) {
        ImGui::SameLine(0, 20);
        ImGui::TextColored(ImVec4(1.0f, 0.82f, 0.30f, 1.0f), "%s", st.status_msg.c_str());
      }
      ImGui::EndMenuBar();
    }

    // Row 1: Source & Capture controls
    if (!running) {
      ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.14f, 0.52f, 0.30f, 1.0f));
      if (ImGui::Button("LIVE MT7927")) {
        std::string err;
        if (!eng.start_live(st.sock_path, st.lo_mhz, 40, &err)) st.status_msg = "Live error: " + err;
        else st.status_msg = "Streaming live 40 MSps from MT7927";
      }
      ImGui::PopStyleColor();
    } else {
      ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.72f, 0.18f, 0.18f, 1.0f));
      if (ImGui::Button("STOP")) {
        eng.stop();
        st.status_msg = "Stopped";
      }
      ImGui::PopStyleColor();
    }

    ImGui::SameLine();
    bool paused = eng.paused();
    if (ImGui::Button(paused ? "Resume" : "Pause")) eng.set_paused(!paused);
    ImGui::SameLine();
    if (ImGui::Button("Clear")) {
      eng.clear();
      st.selected_id = 0;
      st.has_m1 = st.has_m2 = false;
      st.waterfall.clear();
    }

    ImGui::SameLine(0, 10);
    ImGui::SetNextItemWidth(72);
    const char* lo_items[] = {"2442", "2422", "2462"};
    int lo_idx = (st.lo_mhz == 2422) ? 1 : (st.lo_mhz == 2462 ? 2 : 0);
    if (ImGui::Combo("LO##lo", &lo_idx, lo_items, 3)) {
      st.lo_mhz = (lo_idx == 1) ? 2422 : (lo_idx == 2 ? 2462 : 2442);
    }

    ImGui::SameLine(0, 10);
    ImGui::SetNextItemWidth(220);
    ImGui::InputText("##wf0", st.replay_path, sizeof(st.replay_path));
    ImGui::SameLine();
    if (ImGui::Button("Replay .wf0")) {
      std::string err;
      eng.clear();
      st.selected_id = 0;
      if (!eng.start_replay(st.replay_path, double(st.replay_speed), st.replay_loop, &err)) {
        st.status_msg = "Replay error: " + err;
      } else {
        st.status_msg = std::string("Replaying ") + st.replay_path;
      }
    }
    ImGui::SameLine();
    ImGui::SetNextItemWidth(52);
    ImGui::DragFloat("x##spd", &st.replay_speed, 0.25f, 0.0f, 10.0f, "%.1f");
    if (ImGui::IsItemHovered()) ImGui::SetTooltip("Replay speed (0 = max CPU speed, 1.0 = real-time)");

    ImGui::SameLine(0, 12);
    if (ImGui::Button("Export PCAPNG")) {
      bool ok = eng.store().export_pcapng(st.export_path);
      st.status_msg = ok ? (std::string("Exported ") + st.export_path) : "PCAPNG export failed";
    }
    ImGui::SameLine();
    if (ImGui::Button("Reset Layout")) {
      st.layout_initialized = false;
    }

    // Row 2: Live Telemetry Strip
    double le_pct = stats.pkts_le ? (100.0 * double(stats.pkts_le_crc_ok) / double(stats.pkts_le)) : 0.0;
    double br_pct = stats.pkts_bredr ? (100.0 * double(stats.pkts_bredr_ok) / double(stats.pkts_bredr)) : 0.0;
    ImGui::Text("Rate: %.1f MSps  |  Drops: %llu/%llu  |  Det: %.0f%%  Wrk: %.0f%%  Q: %d  |  Pkts: %zu (LE %llu %.0f%%, BR/EDR %llu %.0f%%)  |  WS: %llu/%llu (%.1f ms)",
                stats.source_rate_msps,
                (unsigned long long)stats.dropped_records, (unsigned long long)stats.jobs_dropped,
                stats.detector_load * 100.0, stats.worker_load * 100.0, stats.queue_depth,
                eng.store().count(),
                (unsigned long long)stats.pkts_le, le_pct,
                (unsigned long long)stats.pkts_bredr, br_pct,
                (unsigned long long)stats.ws_dissected, (unsigned long long)stats.ws_sent,
                stats.ws_lag_ms);
  }
  ImGui::End();
}

}  // namespace

void render_workstation(Engine& eng, UiState& st) {
  draw_top_toolbar(eng, st);

  ImGuiID dockspace_id = ImGui::DockSpaceOverViewport(0, ImGui::GetMainViewport(),
                                                      ImGuiDockNodeFlags_PassthruCentralNode);
  if (!st.layout_initialized) {
    build_default_ellisys_layout(dockspace_id);
    st.layout_initialized = true;
  }

  draw_overview_window(eng, st);
  draw_timing_window(eng, st);
  draw_spectrum_window(eng, st);
  draw_details_and_hex_windows(eng, st);
  draw_phy_window(eng, st);
  draw_devices_window(eng, st);
}

}  // namespace rta::ui
