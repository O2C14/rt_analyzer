#include "ui/app_ui.h"
#include "ui/theme.h"
#include "imgui.h"
#include <algorithm>
#include <cmath>
#include <cstdio>

namespace rta::ui {

void draw_timing_window(Engine& eng, UiState& st) {
  if (!ImGui::Begin("Instant Timing View")) {
    ImGui::End();
    return;
  }

  // Controls bar
  if (ImGui::SmallButton("Zoom +")) {
    double mid = st.tm_t0 + 0.5 * st.tm_span;
    st.tm_span = std::max(50e-6, st.tm_span * 0.5);
    st.tm_t0 = std::max(0.0, mid - 0.5 * st.tm_span);
    st.tm_live_edge = false;
  }
  ImGui::SameLine();
  if (ImGui::SmallButton("Zoom -")) {
    double mid = st.tm_t0 + 0.5 * st.tm_span;
    st.tm_span = std::min(30.0, st.tm_span * 2.0);
    st.tm_t0 = std::max(0.0, mid - 0.5 * st.tm_span);
    st.tm_live_edge = false;
  }
  ImGui::SameLine();
  if (ImGui::SmallButton("Fit")) {
    eng.store().with_read_lock([&](const std::vector<PacketEntry>& pkts) {
      double a = 1e18, b = -1.0;
      for (const auto& e : pkts) {
        if (!packet_visible_global(e.pkt, st)) continue;
        double ts = samples_to_us(e.pkt.t_start, eng.store().fs_hz()) * 1e-6;
        double te = samples_to_us(e.pkt.t_end, eng.store().fs_hz()) * 1e-6;
        if (ts < a) a = ts;
        if (te > b) b = te;
      }
      if (b > a) {
        st.tm_t0 = std::max(0.0, a - 0.005);
        st.tm_span = std::max(0.005, (b - a) * 1.05);
        st.tm_live_edge = false;
      }
    });
  }
  ImGui::SameLine();
  ImGui::Checkbox("Live Edge", &st.tm_live_edge);
  ImGui::SameLine();
  ImGui::Checkbox("By RF Ch", &st.tm_by_channel);
  ImGui::SameLine(0, 12);
  std::string win_str = format_delta_time(st.tm_span, st.time_unit);
  ImGui::TextDisabled("Window: %s", win_str.c_str());

  if (st.has_m1 && st.has_m2) {
    double dt = std::abs(st.m2_sec - st.m1_sec);
    std::string dt_s = format_delta_time(dt, st.time_unit);
    ImGui::SameLine(0, 14);
    ImGui::TextColored(ImVec4(1.0f, 0.85f, 0.30f, 1.0f),
                       "M1-M2: %s (%.1f Hz)",
                       dt_s.c_str(), dt > 1e-9 ? 1.0 / dt : 0.0);
  } else {
    ImGui::SameLine(0, 14);
    ImGui::TextDisabled("Wheel: zoom | Drag: pan | Click: jump Overview | Shift+Click: M2");
  }

  ImVec2 avail = ImGui::GetContentRegionAvail();
  if (avail.x < 40 || avail.y < 40) {
    ImGui::End();
    return;
  }

  ImVec2 p0 = ImGui::GetCursorScreenPos();
  ImVec2 p1(p0.x + avail.x, p0.y + avail.y);
  ImGui::InvisibleButton("timing_canvas", avail, ImGuiButtonFlags_MouseButtonLeft);
  bool hovered = ImGui::IsItemHovered();
  bool active  = ImGui::IsItemActive();

  const float left_margin = 72.0f;
  const float top_margin = 20.0f;
  float plot_x0 = p0.x + left_margin;
  float plot_x1 = p1.x - 4.0f;
  float plot_y0 = p0.y + top_margin;
  float plot_y1 = p1.y - 4.0f;
  float plot_w = std::max(10.0f, plot_x1 - plot_x0);
  float plot_h = std::max(10.0f, plot_y1 - plot_y0);

  eng.store().with_read_lock([&](const std::vector<PacketEntry>& pkts) {
    if (st.tm_live_edge && !pkts.empty()) {
      double latest = samples_to_us(pkts.back().pkt.t_end, eng.store().fs_hz()) * 1e-6;
      st.tm_t0 = std::max(0.0, latest - st.tm_span * 0.92);
    }

    if (hovered && ImGui::GetIO().MouseWheel != 0.0f) {
      float mx = ImGui::GetIO().MousePos.x;
      double frac = std::max(0.0, std::min(1.0, double(mx - plot_x0) / double(plot_w)));
      double t_anchor = st.tm_t0 + frac * st.tm_span;
      double factor = (ImGui::GetIO().MouseWheel > 0.0f) ? 0.78 : 1.28;
      st.tm_span = std::max(20e-6, std::min(30.0, st.tm_span * factor));
      st.tm_t0 = std::max(0.0, t_anchor - frac * st.tm_span);
      st.tm_live_edge = false;
    }

    if (active && ImGui::IsMouseDragging(ImGuiMouseButton_Left, 3.0f)) {
      float dx = ImGui::GetIO().MouseDelta.x;
      st.tm_t0 = std::max(0.0, st.tm_t0 - (double(dx) / double(plot_w)) * st.tm_span);
      st.tm_live_edge = false;
    }

    ImDrawList* dl = ImGui::GetWindowDrawList();
    dl->PushClipRect(p0, p1, true);
    dl->AddRectFilled(p0, p1, IM_COL32(14, 18, 26, 255));
    dl->AddRectFilled(ImVec2(p0.x, p0.y), ImVec2(p1.x, plot_y0), IM_COL32(22, 28, 40, 255));
    dl->AddLine(ImVec2(plot_x0, p0.y), ImVec2(plot_x0, p1.y), IM_COL32(50, 62, 82, 255));
    dl->AddLine(ImVec2(p0.x, plot_y0), ImVec2(p1.x, plot_y0), IM_COL32(50, 62, 82, 255));

    // Swimlane definitions: 7 PHY lanes including dedicated mHDT (5) and QHS (6) rows!
    const int n_lanes = st.tm_by_channel ? 8 : 7;
    const char* phy_lanes[7] = {"BLE ADV", "BLE 1M/2M", "BR 1M", "EDR 2M", "EDR 3M", "mHDT", "QHS"};
    const char* ch_lanes[8]  = {"Ch 0-9", "Ch 10-19", "Ch 20-29", "Ch 30-39",
                                "Ch 40-49", "Ch 50-59", "Ch 60-69", "Ch 70-78"};
    float lane_h = plot_h / float(n_lanes);

    for (int l = 0; l < n_lanes; ++l) {
      float ly0 = plot_y0 + float(l) * lane_h;
      float ly1 = ly0 + lane_h;
      if (l & 1) dl->AddRectFilled(ImVec2(plot_x0, ly0), ImVec2(plot_x1, ly1), IM_COL32(20, 25, 36, 160));
      dl->AddLine(ImVec2(p0.x, ly1), ImVec2(p1.x, ly1), IM_COL32(36, 44, 58, 200));
      const char* lbl = st.tm_by_channel ? ch_lanes[l] : phy_lanes[l];
      ImU32 lbl_col = IM_COL32(175, 190, 215, 255);
      if (!st.tm_by_channel && l == 5) {
        lbl_col = st.show_mhdt ? IM_COL32(255, 175, 255, 255) : IM_COL32(110, 118, 132, 200);
      } else if (!st.tm_by_channel && l == 6) {
        lbl_col = st.show_qhs ? IM_COL32(255, 175, 95, 255) : IM_COL32(110, 118, 132, 200);
      }
      dl->AddText(ImVec2(p0.x + 5.0f, ly0 + (lane_h - 14.0f) * 0.5f), lbl_col, lbl);
    }

    // Time grid ticks in global TimeUnit
    const int n_ticks = 8;
    for (int k = 0; k <= n_ticks; ++k) {
      float x = plot_x0 + (float(k) / float(n_ticks)) * plot_w;
      double t = st.tm_t0 + (double(k) / double(n_ticks)) * st.tm_span;
      dl->AddLine(ImVec2(x, plot_y0), ImVec2(x, plot_y1), IM_COL32(42, 52, 68, 120));
      std::string ts = format_time(t, st.time_unit);
      dl->AddText(ImVec2(x + 3.0f, p0.y + 3.0f), IM_COL32(150, 168, 195, 255), ts.c_str());
    }

    // Binary search visible packets [tm_t0 - 0.004, tm_t0 + tm_span]
    double t_lo = st.tm_t0 - 0.004;
    double t_hi = st.tm_t0 + st.tm_span;
    auto it = std::lower_bound(pkts.begin(), pkts.end(), t_lo,
                               [&](const PacketEntry& e, double v) {
                                 return samples_to_us(e.pkt.t_start, eng.store().fs_hz()) * 1e-6 < v;
                               });

    ImVec2 mpos = ImGui::GetIO().MousePos;
    bool clicked = hovered && ImGui::IsMouseClicked(ImGuiMouseButton_Left) &&
                   !ImGui::IsMouseDragging(ImGuiMouseButton_Left, 3.0f);
    bool shift = ImGui::GetIO().KeyShift;
    uint64_t hover_id = 0;
    const PacketEntry* hover_pe = nullptr;

    for (; it != pkts.end(); ++it) {
      const auto& p = it->pkt;
      double ts = samples_to_us(p.t_start, eng.store().fs_hz()) * 1e-6;
      if (ts > t_hi) break;
      double te = samples_to_us(p.t_end, eng.store().fs_hz()) * 1e-6;
      if (te < st.tm_t0) continue;
      if (!packet_visible_global(p, st)) continue;

      int lane = 0;
      if (st.tm_by_channel) {
        lane = std::max(0, std::min(7, p.rf_ch / 10));
      } else {
        if (p.kind == PktKind::LE && p.aa == uint32_t(kBleAdvAA)) lane = 0;
        else if (p.kind == PktKind::LE)                           lane = 1;
        else if (p.phy == Phy::BR1M)                              lane = 2;
        else if (p.phy == Phy::EDR2M)                             lane = 3;
        else if (p.phy == Phy::EDR3M)                             lane = 4;
        else if (phy_is_mhdt(p.phy))                              lane = 5;  // mHDT
        else                                                      lane = 6;  // QHS
      }

      float x0 = plot_x0 + float((ts - st.tm_t0) / st.tm_span) * plot_w;
      float x1 = plot_x0 + float((te - st.tm_t0) / st.tm_span) * plot_w;
      if (x1 - x0 < 3.0f) x1 = x0 + 3.0f;
      x0 = std::max(plot_x0, x0);
      x1 = std::min(plot_x1, x1);
      float y0 = plot_y0 + float(lane) * lane_h + 3.0f;
      float y1 = plot_y0 + float(lane + 1) * lane_h - 3.0f;
      if (y1 < y0 + 2.0f) y1 = y0 + 2.0f;

      ImU32 fill = rssi_scaled_color(phy_color_u32(p.phy), p.rssi_dbm);
      if (!p.crc_ok) fill = (fill & 0x00FFFFFFu) | 0x99000000u;
      dl->AddRectFilled(ImVec2(x0, y0), ImVec2(x1, y1), fill, 2.0f);

      if (p.id == st.selected_id) {
        dl->AddRect(ImVec2(x0 - 1.5f, y0 - 1.5f), ImVec2(x1 + 1.5f, y1 + 1.5f),
                    IM_COL32(255, 240, 120, 255), 2.0f, 0, 2.2f);
      } else if (!p.crc_ok) {
        dl->AddRect(ImVec2(x0, y0), ImVec2(x1, y1), IM_COL32(230, 80, 80, 210), 2.0f, 0, 1.0f);
      }

      if (x1 - x0 > 38.0f && y1 - y0 >= 12.0f) {
        const char* txt = (it->has_ws && !it->ws.protocol.empty()) ? it->ws.protocol.c_str()
                                                                   : p.type_name.c_str();
        dl->AddText(ImVec2(x0 + 3.0f, y0 + (y1 - y0 - 13.0f) * 0.5f), IM_COL32(10, 14, 22, 240), txt);
      }

      if (hovered && mpos.x >= x0 - 2.0f && mpos.x <= x1 + 2.0f && mpos.y >= y0 && mpos.y <= y1) {
        hover_id = p.id;
        hover_pe = &(*it);
        if (clicked && !shift) {
          st.selected_id = p.id;
          st.follow_tail = false;
          st.scroll_to_selected = true;
          st.hl_pos = -1;
          st.hl_size = 0;
        }
      }
    }

    // Draw shared multi-anchors from RF Channel Timing View
    for (size_t i = 0; i < st.anchors.size(); ++i) {
      double at = st.anchors[i].t_sec;
      if (at < st.tm_t0 || at > st.tm_t0 + st.tm_span) continue;
      float ax = plot_x0 + float((at - st.tm_t0) / st.tm_span) * plot_w;
      dl->AddLine(ImVec2(ax, plot_y0), ImVec2(ax, plot_y1), IM_COL32(255, 210, 70, 190), 1.5f);
      char abuf[32];
      std::snprintf(abuf, sizeof(abuf), "A%zu", i + 1);
      dl->AddText(ImVec2(ax + 2.0f, plot_y0 + 1.0f), IM_COL32(255, 225, 110, 230), abuf);
    }

    // M1 / M2 vertical cursors
    auto draw_marker = [&](double t_sec, ImU32 col, const char* lbl) {
      if (t_sec < st.tm_t0 || t_sec > st.tm_t0 + st.tm_span) return;
      float mx = plot_x0 + float((t_sec - st.tm_t0) / st.tm_span) * plot_w;
      dl->AddLine(ImVec2(mx, plot_y0), ImVec2(mx, plot_y1), col, 1.8f);
      dl->AddText(ImVec2(mx + 3.0f, plot_y1 - 15.0f), col, lbl);
    };
    if (st.has_m1) draw_marker(st.m1_sec, IM_COL32(80, 230, 255, 230), "M1");
    if (st.has_m2) draw_marker(st.m2_sec, IM_COL32(255, 195, 60, 230), "M2");

    if (clicked && shift && mpos.x >= plot_x0 && mpos.x <= plot_x1) {
      st.m2_sec = st.tm_t0 + double(mpos.x - plot_x0) / double(plot_w) * st.tm_span;
      st.has_m2 = true;
    }

    if (hover_id != 0 && hover_pe) {
      const auto& p = hover_pe->pkt;
      std::string ts_str = format_time(samples_to_us(p.t_start, eng.store().fs_hz()) * 1e-6, st.time_unit);
      std::string dur_str = format_delta_time(samples_to_us(p.t_end - p.t_start, eng.store().fs_hz()) * 1e-6, st.time_unit);
      ImGui::BeginTooltip();
      ImGui::Text("#%llu  %s  Ch %d (%d MHz)  RSSI %.1f dBm",
                  (unsigned long long)p.id, phy_name(p.phy), p.rf_ch, 2402 + p.rf_ch, p.rssi_dbm);
      ImGui::Text("Start: %s  |  Dur: %s  |  CRC: %s",
                  ts_str.c_str(), dur_str.c_str(), p.crc_ok ? "OK" : "ERR");
      const std::string& info = (hover_pe->has_ws && !hover_pe->ws.info.empty())
                                    ? hover_pe->ws.info : p.summary;
      ImGui::TextUnformatted(info.c_str());
      ImGui::EndTooltip();
    }

    dl->PopClipRect();
  });

  ImGui::End();
}

}  // namespace rta::ui
