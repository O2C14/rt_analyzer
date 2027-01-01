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
      if (!pkts.empty()) {
        double a = samples_to_us(pkts.front().pkt.t_start) * 1e-6;
        double b = samples_to_us(pkts.back().pkt.t_end) * 1e-6;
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
  ImGui::SameLine(0, 14);
  if (st.tm_span >= 1.0)      ImGui::TextDisabled("Window: %.3f s", st.tm_span);
  else if (st.tm_span >= 1e-3) ImGui::TextDisabled("Window: %.2f ms", st.tm_span * 1e3);
  else                         ImGui::TextDisabled("Window: %.1f us", st.tm_span * 1e6);

  if (st.has_m1 && st.has_m2) {
    double dt = std::abs(st.m2_sec - st.m1_sec);
    ImGui::SameLine(0, 14);
    ImGui::TextColored(ImVec4(1.0f, 0.85f, 0.30f, 1.0f),
                       "M1-M2: %.3f ms (%.1f us, %.1f Hz)",
                       dt * 1e3, dt * 1e6, dt > 1e-9 ? 1.0 / dt : 0.0);
  } else {
    ImGui::SameLine(0, 14);
    ImGui::TextDisabled("Wheel: zoom at cursor | Drag: pan | Shift+Click: M2");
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

  const float left_margin = 68.0f;
  const float top_margin = 20.0f;
  float plot_x0 = p0.x + left_margin;
  float plot_x1 = p1.x - 4.0f;
  float plot_y0 = p0.y + top_margin;
  float plot_y1 = p1.y - 4.0f;
  float plot_w = std::max(10.0f, plot_x1 - plot_x0);
  float plot_h = std::max(10.0f, plot_y1 - plot_y0);

  // Live edge tracking
  eng.store().with_read_lock([&](const std::vector<PacketEntry>& pkts) {
    if (st.tm_live_edge && !pkts.empty()) {
      double latest = samples_to_us(pkts.back().pkt.t_end) * 1e-6;
      st.tm_t0 = std::max(0.0, latest - st.tm_span * 0.92);
    }

    // Cursor-anchored smooth wheel zoom!
    if (hovered && ImGui::GetIO().MouseWheel != 0.0f) {
      float mx = ImGui::GetIO().MousePos.x;
      double frac = std::max(0.0, std::min(1.0, double(mx - plot_x0) / double(plot_w)));
      double t_anchor = st.tm_t0 + frac * st.tm_span;
      double factor = (ImGui::GetIO().MouseWheel > 0.0f) ? 0.78 : 1.28;
      st.tm_span = std::max(20e-6, std::min(30.0, st.tm_span * factor));
      st.tm_t0 = std::max(0.0, t_anchor - frac * st.tm_span);
      st.tm_live_edge = false;
    }

    // Drag pan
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

    // Swimlane definitions
    const int n_lanes = st.tm_by_channel ? 8 : 5;
    const char* phy_lanes[5] = {"BLE ADV", "BLE 1M/2M", "BR 1M", "EDR 2M", "EDR 3M"};
    const char* ch_lanes[8]  = {"Ch 0-9", "Ch 10-19", "Ch 20-29", "Ch 30-39",
                                "Ch 40-49", "Ch 50-59", "Ch 60-69", "Ch 70-78"};
    float lane_h = plot_h / float(n_lanes);

    for (int l = 0; l < n_lanes; ++l) {
      float ly0 = plot_y0 + float(l) * lane_h;
      float ly1 = ly0 + lane_h;
      if (l & 1) dl->AddRectFilled(ImVec2(plot_x0, ly0), ImVec2(plot_x1, ly1), IM_COL32(20, 25, 36, 160));
      dl->AddLine(ImVec2(p0.x, ly1), ImVec2(p1.x, ly1), IM_COL32(36, 44, 58, 200));
      const char* lbl = st.tm_by_channel ? ch_lanes[l] : phy_lanes[l];
      dl->AddText(ImVec2(p0.x + 5.0f, ly0 + (lane_h - 14.0f) * 0.5f), IM_COL32(175, 190, 215, 255), lbl);
    }

    // Time grid ticks
    const int n_ticks = 8;
    for (int k = 0; k <= n_ticks; ++k) {
      float x = plot_x0 + (float(k) / float(n_ticks)) * plot_w;
      double t = st.tm_t0 + (double(k) / double(n_ticks)) * st.tm_span;
      dl->AddLine(ImVec2(x, plot_y0), ImVec2(x, plot_y1), IM_COL32(42, 52, 68, 120));
      char tbuf[32];
      if (st.tm_span < 0.005) std::snprintf(tbuf, sizeof(tbuf), "%.3fms", t * 1e3);
      else                    std::snprintf(tbuf, sizeof(tbuf), "%.4fs", t);
      dl->AddText(ImVec2(x + 3.0f, p0.y + 3.0f), IM_COL32(150, 168, 195, 255), tbuf);
    }

    // Binary search visible packets [tm_t0 - 0.004, tm_t0 + tm_span]
    double t_lo = st.tm_t0 - 0.004;
    double t_hi = st.tm_t0 + st.tm_span;
    auto it = std::lower_bound(pkts.begin(), pkts.end(), t_lo,
                               [](const PacketEntry& e, double v) {
                                 return samples_to_us(e.pkt.t_start) * 1e-6 < v;
                               });

    ImVec2 mpos = ImGui::GetIO().MousePos;
    bool clicked = hovered && ImGui::IsMouseClicked(ImGuiMouseButton_Left) && !ImGui::IsMouseDragging(ImGuiMouseButton_Left, 3.0f);
    bool shift = ImGui::GetIO().KeyShift;
    uint64_t hover_id = 0;

    for (; it != pkts.end(); ++it) {
      const auto& p = it->pkt;
      double ts = samples_to_us(p.t_start) * 1e-6;
      if (ts > t_hi) break;
      double te = samples_to_us(p.t_end) * 1e-6;
      if (te < st.tm_t0) continue;

      int lane = 0;
      if (st.tm_by_channel) {
        lane = std::max(0, std::min(7, p.rf_ch / 10));
      } else {
        if (p.kind == PktKind::LE && p.aa == uint32_t(kBleAdvAA)) lane = 0;
        else if (p.kind == PktKind::LE)                           lane = 1;
        else if (p.phy == Phy::BR1M)                              lane = 2;
        else if (p.phy == Phy::EDR2M)                             lane = 3;
        else                                                      lane = 4;
      }

      float x0 = plot_x0 + float((ts - st.tm_t0) / st.tm_span) * plot_w;
      float x1 = plot_x0 + float((te - st.tm_t0) / st.tm_span) * plot_w;
      if (x1 - x0 < 2.5f) x1 = x0 + 2.5f;
      x0 = std::max(plot_x0, x0);
      x1 = std::min(plot_x1, x1);

      float by0 = plot_y0 + float(lane) * lane_h + 3.0f;
      float by1 = plot_y0 + float(lane + 1) * lane_h - 3.0f;
      ImU32 col = p.crc_ok ? phy_color_u32(p.phy) : IM_COL32(220, 72, 72, 230);
      dl->AddRectFilled(ImVec2(x0, by0), ImVec2(x1, by1), col, 2.0f);
      if (p.id == st.selected_id) {
        dl->AddRect(ImVec2(x0 - 1, by0 - 1), ImVec2(x1 + 1, by1 + 1), IM_COL32(255, 255, 255, 255), 2.0f, 0, 2.0f);
      }

      if (x1 - x0 >= 38.0f) {
        const char* lbl = (it->has_ws && !it->ws.protocol.empty()) ? it->ws.protocol.c_str() : p.type_name.c_str();
        dl->AddText(ImVec2(x0 + 3.0f, by0 + (by1 - by0 - 13.0f) * 0.5f), IM_COL32(10, 14, 22, 255), lbl);
      }

      if (hovered && mpos.x >= x0 && mpos.x <= x1 && mpos.y >= by0 && mpos.y <= by1) {
        hover_id = p.id;
        if (clicked && !shift) {
          st.selected_id = p.id;
          st.follow_tail = false;
        }
      }
    }

    if (clicked && shift && mpos.x >= plot_x0 && mpos.x <= plot_x1) {
      st.m2_sec = st.tm_t0 + double(mpos.x - plot_x0) / double(plot_w) * st.tm_span;
      st.has_m2 = true;
    }

    // M1 / M2 vertical cursors
    auto draw_cursor = [&](double t_sec, const char* tag, ImU32 c) {
      if (t_sec < st.tm_t0 || t_sec > st.tm_t0 + st.tm_span) return;
      float x = plot_x0 + float((t_sec - st.tm_t0) / st.tm_span) * plot_w;
      dl->AddLine(ImVec2(x, plot_y0), ImVec2(x, plot_y1), c, 1.5f);
      dl->AddText(ImVec2(x + 3.0f, plot_y0 + 2.0f), c, tag);
    };
    if (st.has_m1) draw_cursor(st.m1_sec, "M1", IM_COL32(255, 215, 64, 255));
    if (st.has_m2) draw_cursor(st.m2_sec, "M2", IM_COL32(120, 220, 255, 255));

    if (hover_id != 0) {
      PacketEntry pe;
      if (eng.store().get_by_id(hover_id, pe)) {
        ImGui::BeginTooltip();
        ImGui::Text("#%llu | %s | Ch %d (%d MHz) | %.1f dBm | %.1f us",
                    (unsigned long long)pe.pkt.id, phy_name(pe.pkt.phy),
                    pe.pkt.rf_ch, 2402 + pe.pkt.rf_ch, pe.pkt.rssi_dbm,
                    samples_to_us(pe.pkt.t_end - pe.pkt.t_start));
        ImGui::TextUnformatted((pe.has_ws && !pe.ws.info.empty()) ? pe.ws.info.c_str() : pe.pkt.summary.c_str());
        ImGui::EndTooltip();
      }
    }

    dl->PopClipRect();
  });

  ImGui::End();
}

}  // namespace rta::ui
