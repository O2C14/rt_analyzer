#include "ui/app_ui.h"
#include "ui/theme.h"
#include "imgui.h"
#include <algorithm>
#include <cmath>
#include <cstdio>
#include <vector>

namespace rta::ui {

namespace {

void sort_anchors(std::vector<TimeAnchor>& anchors) {
  std::sort(anchors.begin(), anchors.end(),
            [](const TimeAnchor& a, const TimeAnchor& b) { return a.t_sec < b.t_sec; });
}

struct SnapResult {
  bool     snapped = false;
  double   t_sec = 0.0;
  uint64_t pkt_id = 0;
  bool     is_end = false;
  float    snap_x = 0.0f;
};

SnapResult find_packet_edge_snap(const std::vector<PacketEntry>& pkts, const UiState& st,
                                 double fs_hz, double t_cursor, float plot_x0, float plot_w, float px_thresh) {
  SnapResult res;
  res.t_sec = t_cursor;
  if (!st.snap_edges || st.tm_span <= 0.0) return res;

  double dt_thresh = (double(px_thresh) / double(std::max(1.0f, plot_w))) * st.tm_span;
  double best_dt = dt_thresh;

  double t_lo = st.tm_t0 - 0.005;
  double t_hi = st.tm_t0 + st.tm_span + 0.005;
  auto it = std::lower_bound(pkts.begin(), pkts.end(), t_lo,
                             [&](const PacketEntry& e, double v) {
                               return samples_to_us(e.pkt.t_start, fs_hz) * 1e-6 < v;
                             });
  for (; it != pkts.end(); ++it) {
    const auto& p = it->pkt;
    double ts = samples_to_us(p.t_start, fs_hz) * 1e-6;
    if (ts > t_hi) break;
    if (!packet_visible_global(p, st)) continue;
    double te = samples_to_us(p.t_end, fs_hz) * 1e-6;

    double d0 = std::abs(ts - t_cursor);
    if (d0 < best_dt) {
      best_dt = d0;
      res.snapped = true;
      res.t_sec = ts;
      res.pkt_id = p.id;
      res.is_end = false;
    }
    double d1 = std::abs(te - t_cursor);
    if (d1 < best_dt) {
      best_dt = d1;
      res.snapped = true;
      res.t_sec = te;
      res.pkt_id = p.id;
      res.is_end = true;
    }
  }
  res.snap_x = plot_x0 + float((res.t_sec - st.tm_t0) / st.tm_span) * plot_w;
  return res;
}

}  // namespace

void draw_rf_timing_window(Engine& eng, UiState& st) {
  if (!ImGui::Begin("RF Channel Timing View")) {
    ImGui::End();
    return;
  }

  // Top control strip
  ImGui::Checkbox("Active Ch Only", &st.rf_active_only);
  ImGui::SameLine();
  ImGui::Checkbox("Snap Edges", &st.snap_edges);
  ImGui::SameLine();
  if (st.add_anchor_mode) ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.75f, 0.55f, 0.12f, 1.0f));
  if (ImGui::SmallButton(st.add_anchor_mode ? "+ Anchor [ON]" : "+ Anchor")) {
    st.add_anchor_mode = !st.add_anchor_mode;
  }
  if (st.add_anchor_mode) ImGui::PopStyleColor();
  ImGui::SameLine();
  if (ImGui::SmallButton("Clear Anchors")) {
    st.anchors.clear();
    st.dragging_anchor_idx = -1;
  }
  ImGui::SameLine(0, 10);
  ImGui::TextDisabled("Alt+Click: anchor | Drag: move | Hover gap: dt");

  ImVec2 avail = ImGui::GetContentRegionAvail();
  if (avail.x < 180 || avail.y < 60) {
    ImGui::End();
    return;
  }

  const float panel_w = std::min(185.0f, std::max(140.0f, avail.x * 0.28f));
  float canvas_w = std::max(80.0f, avail.x - panel_w - 6.0f);

  // Left: Exact RF-channel x Time canvas
  ImGui::BeginChild("rf_canvas_child", ImVec2(canvas_w, avail.y), false,
                    ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse);

  ImVec2 p0 = ImGui::GetCursorScreenPos();
  ImVec2 csz = ImGui::GetContentRegionAvail();
  ImVec2 p1(p0.x + csz.x, p0.y + csz.y);
  ImGui::InvisibleButton("rf_timing_canvas", csz,
                         ImGuiButtonFlags_MouseButtonLeft | ImGuiButtonFlags_MouseButtonRight);
  bool hovered = ImGui::IsItemHovered();
  bool active  = ImGui::IsItemActive();

  const float left_margin = 74.0f;
  const float top_margin  = 20.0f;
  float plot_x0 = p0.x + left_margin;
  float plot_x1 = p1.x - 4.0f;
  float plot_y0 = p0.y + top_margin;
  float plot_y1 = p1.y - 4.0f;
  float plot_w  = std::max(10.0f, plot_x1 - plot_x0);
  float plot_h  = std::max(10.0f, plot_y1 - plot_y0);

  eng.store().with_read_lock([&](const std::vector<PacketEntry>& pkts) {
    // Determine rows (exact RF channels 0..78)
    std::vector<int> rows;
    int ch_to_row[79];
    std::fill(std::begin(ch_to_row), std::end(ch_to_row), -1);

    if (st.rf_active_only) {
      bool present[79] = {};
      for (const auto& e : pkts) {
        if (!packet_visible_global(e.pkt, st)) continue;
        if (e.pkt.rf_ch >= 0 && e.pkt.rf_ch < 79) present[e.pkt.rf_ch] = true;
      }
      for (int ch = 0; ch < 79; ++ch) {
        if (present[ch]) {
          ch_to_row[ch] = static_cast<int>(rows.size());
          rows.push_back(ch);
        }
      }
    }
    if (rows.empty()) {
      for (int ch = 0; ch < 79; ++ch) {
        ch_to_row[ch] = ch;
        rows.push_back(ch);
      }
    }

    int n_rows = static_cast<int>(rows.size());
    float row_h = plot_h / float(std::max(1, n_rows));

    // Wheel zoom synchronized with st.tm_t0 / st.tm_span
    ImVec2 mpos = ImGui::GetIO().MousePos;
    if (hovered && ImGui::GetIO().MouseWheel != 0.0f) {
      double frac = std::max(0.0, std::min(1.0, double(mpos.x - plot_x0) / double(plot_w)));
      double t_pivot = st.tm_t0 + frac * st.tm_span;
      double factor = (ImGui::GetIO().MouseWheel > 0.0f) ? 0.78 : 1.28;
      st.tm_span = std::max(20e-6, std::min(30.0, st.tm_span * factor));
      st.tm_t0 = std::max(0.0, t_pivot - frac * st.tm_span);
      st.tm_live_edge = false;
    }

    // Check anchor hit-test before pan/click
    int hover_anchor = -1;
    if (hovered && mpos.x >= plot_x0 && mpos.x <= plot_x1) {
      float best_dx = 7.0f;
      for (size_t i = 0; i < st.anchors.size(); ++i) {
        float ax = plot_x0 + float((st.anchors[i].t_sec - st.tm_t0) / st.tm_span) * plot_w;
        float dx = std::abs(mpos.x - ax);
        if (dx < best_dx) {
          best_dx = dx;
          hover_anchor = static_cast<int>(i);
        }
      }
    }

    // Start dragging an anchor
    if (hovered && hover_anchor >= 0 && ImGui::IsMouseClicked(ImGuiMouseButton_Left)) {
      st.dragging_anchor_idx = hover_anchor;
    }
    if (st.dragging_anchor_idx >= 0) {
      if (ImGui::IsMouseDown(ImGuiMouseButton_Left) &&
          st.dragging_anchor_idx < static_cast<int>(st.anchors.size())) {
        double t_cur = st.tm_t0 + std::max(0.0, std::min(1.0, double(mpos.x - plot_x0) / double(plot_w))) * st.tm_span;
        auto snap = find_packet_edge_snap(pkts, st, eng.store().fs_hz(), t_cur, plot_x0, plot_w, 10.0f);
        auto& a = st.anchors[size_t(st.dragging_anchor_idx)];
        a.t_sec = snap.t_sec;
        a.snapped = snap.snapped;
        a.snap_pkt_id = snap.pkt_id;
        a.snap_is_end = snap.is_end;
      } else {
        sort_anchors(st.anchors);
        st.dragging_anchor_idx = -1;
      }
    } else if (active && ImGui::IsMouseDragging(ImGuiMouseButton_Left, 3.0f)) {
      // Drag pan time window
      float dx = ImGui::GetIO().MouseDelta.x;
      st.tm_t0 = std::max(0.0, st.tm_t0 - (double(dx) / double(plot_w)) * st.tm_span);
      st.tm_live_edge = false;
    }

    // Right-click on anchor deletes it
    if (hovered && hover_anchor >= 0 && ImGui::IsMouseClicked(ImGuiMouseButton_Right)) {
      st.anchors.erase(st.anchors.begin() + hover_anchor);
      hover_anchor = -1;
    }

    ImDrawList* dl = ImGui::GetWindowDrawList();
    dl->PushClipRect(p0, p1, true);
    dl->AddRectFilled(p0, p1, IM_COL32(13, 17, 25, 255));
    dl->AddRectFilled(ImVec2(p0.x, p0.y), ImVec2(p1.x, plot_y0), IM_COL32(22, 28, 40, 255));
    dl->AddLine(ImVec2(plot_x0, p0.y), ImVec2(plot_x0, p1.y), IM_COL32(50, 62, 82, 255));
    dl->AddLine(ImVec2(p0.x, plot_y0), ImVec2(p1.x, plot_y0), IM_COL32(50, 62, 82, 255));

    // Draw RF channel rows
    int label_stride = std::max(1, int(std::ceil(13.0f / std::max(1.0f, row_h))));
    for (int r = 0; r < n_rows; ++r) {
      float ry0 = plot_y0 + float(r) * row_h;
      float ry1 = ry0 + row_h;
      if (r & 1) dl->AddRectFilled(ImVec2(plot_x0, ry0), ImVec2(plot_x1, ry1), IM_COL32(19, 24, 34, 150));
      dl->AddLine(ImVec2(plot_x0, ry1), ImVec2(plot_x1, ry1), IM_COL32(34, 42, 56, 130));
      if ((r % label_stride) == 0) {
        char cbuf[24];
        std::snprintf(cbuf, sizeof(cbuf), "%2d (%d)", rows[size_t(r)], 2402 + rows[size_t(r)]);
        dl->AddText(ImVec2(p0.x + 4.0f, ry0 + std::max(0.0f, (row_h - 13.0f) * 0.5f)),
                    IM_COL32(165, 182, 208, 255), cbuf);
      }
    }

    // Time grid ticks
    const int n_ticks = std::max(2, std::min(6, int(plot_w / 95.0f)));
    for (int k = 0; k <= n_ticks; ++k) {
      float x = plot_x0 + (float(k) / float(n_ticks)) * plot_w;
      double t = st.tm_t0 + (double(k) / double(n_ticks)) * st.tm_span;
      dl->AddLine(ImVec2(x, plot_y0), ImVec2(x, plot_y1), IM_COL32(40, 50, 66, 110));
      std::string ts = format_time(t, st.time_unit);
      dl->AddText(ImVec2(x + 2.0f, p0.y + 3.0f), IM_COL32(148, 166, 192, 255), ts.c_str());
    }

    // Draw visible packets on their exact RF channel row
    double t_lo = st.tm_t0 - 0.004;
    double t_hi = st.tm_t0 + st.tm_span;
    auto it = std::lower_bound(pkts.begin(), pkts.end(), t_lo,
                               [&](const PacketEntry& e, double v) {
                                 return samples_to_us(e.pkt.t_start, eng.store().fs_hz()) * 1e-6 < v;
                               });

    bool alt_down = ImGui::GetIO().KeyAlt;
    bool adding_now = (st.add_anchor_mode || alt_down);
    bool clicked_left = hovered && ImGui::IsMouseClicked(ImGuiMouseButton_Left) &&
                        !ImGui::IsMouseDragging(ImGuiMouseButton_Left, 3.0f) &&
                        hover_anchor < 0 && st.dragging_anchor_idx < 0;

    const PacketEntry* hover_pe = nullptr;
    bool clicked_pkt = false;

    for (; it != pkts.end(); ++it) {
      const auto& p = it->pkt;
      double ts = samples_to_us(p.t_start, eng.store().fs_hz()) * 1e-6;
      if (ts > t_hi) break;
      double te = samples_to_us(p.t_end, eng.store().fs_hz()) * 1e-6;
      if (te < st.tm_t0) continue;
      if (!packet_visible_global(p, st)) continue;
      if (p.rf_ch < 0 || p.rf_ch >= 79) continue;
      int r = ch_to_row[p.rf_ch];
      if (r < 0) continue;

      float x0 = plot_x0 + float((ts - st.tm_t0) / st.tm_span) * plot_w;
      float x1 = plot_x0 + float((te - st.tm_t0) / st.tm_span) * plot_w;
      if (x1 - x0 < 3.0f) x1 = x0 + 3.0f;
      x0 = std::max(plot_x0, x0);
      x1 = std::min(plot_x1, x1);

      float pad = std::min(2.0f, row_h * 0.15f);
      float y0 = plot_y0 + float(r) * row_h + pad;
      float y1 = plot_y0 + float(r + 1) * row_h - pad;
      if (y1 < y0 + 2.0f) y1 = y0 + 2.0f;

      if (p.id == st.selected_id) {
        // Subtle row highlight for selected packet
        dl->AddRectFilled(ImVec2(plot_x0, plot_y0 + float(r) * row_h),
                          ImVec2(plot_x1, plot_y0 + float(r + 1) * row_h),
                          IM_COL32(55, 130, 210, 40));
      }

      ImU32 fill = rssi_scaled_color(phy_color_u32(p.phy), p.rssi_dbm);
      if (!p.crc_ok) fill = (fill & 0x00FFFFFFu) | 0x99000000u;
      dl->AddRectFilled(ImVec2(x0, y0), ImVec2(x1, y1), fill, 1.5f);

      if (p.id == st.selected_id) {
        dl->AddRect(ImVec2(x0 - 1.5f, y0 - 1.5f), ImVec2(x1 + 1.5f, y1 + 1.5f),
                    IM_COL32(255, 240, 120, 255), 2.0f, 0, 2.2f);
      }

      if (hovered && mpos.x >= x0 - 2.0f && mpos.x <= x1 + 2.0f && mpos.y >= y0 - 1.0f && mpos.y <= y1 + 1.0f) {
        hover_pe = &(*it);
        if (clicked_left && !adding_now) {
          st.selected_id = p.id;
          st.follow_tail = false;
          st.scroll_to_selected = true;
          st.hl_pos = -1;
          st.hl_size = 0;
          clicked_pkt = true;
        }
      }
    }

    // Add anchor on Alt+Click or +Anchor mode click
    if (clicked_left && adding_now && !clicked_pkt && mpos.x >= plot_x0 && mpos.x <= plot_x1) {
      double t_cur = st.tm_t0 + double(mpos.x - plot_x0) / double(plot_w) * st.tm_span;
      auto snap = find_packet_edge_snap(pkts, st, eng.store().fs_hz(), t_cur, plot_x0, plot_w, 10.0f);
      TimeAnchor a;
      a.id = st.next_anchor_id++;
      a.t_sec = snap.t_sec;
      a.snapped = snap.snapped;
      a.snap_pkt_id = snap.pkt_id;
      a.snap_is_end = snap.is_end;
      st.anchors.push_back(a);
      sort_anchors(st.anchors);
    }

    // Hover preview of packet-edge snap when in Add Anchor mode or Alt held
    if (hovered && adding_now && mpos.x >= plot_x0 && mpos.x <= plot_x1) {
      double t_cur = st.tm_t0 + double(mpos.x - plot_x0) / double(plot_w) * st.tm_span;
      auto snap = find_packet_edge_snap(pkts, st, eng.store().fs_hz(), t_cur, plot_x0, plot_w, 10.0f);
      ImU32 pcol = snap.snapped ? IM_COL32(80, 245, 255, 220) : IM_COL32(200, 210, 225, 130);
      dl->AddLine(ImVec2(snap.snap_x, plot_y0), ImVec2(snap.snap_x, plot_y1), pcol, 1.2f);
      if (snap.snapped) {
        // Snap diamond marker
        float cy = std::max(plot_y0 + 8.0f, std::min(plot_y1 - 8.0f, mpos.y));
        dl->AddQuadFilled(ImVec2(snap.snap_x, cy - 5.0f), ImVec2(snap.snap_x + 5.0f, cy),
                          ImVec2(snap.snap_x, cy + 5.0f), ImVec2(snap.snap_x - 5.0f, cy),
                          IM_COL32(80, 245, 255, 255));
      }
    }

    // Hover between two adjacent anchors -> highlight band & show delta-t!
    if (hovered && st.anchors.size() >= 2 && mpos.x >= plot_x0 && mpos.x <= plot_x1 &&
        mpos.y >= plot_y0 && mpos.y <= plot_y1) {
      double t_mouse = st.tm_t0 + double(mpos.x - plot_x0) / double(plot_w) * st.tm_span;
      for (size_t i = 0; i + 1 < st.anchors.size(); ++i) {
        double t0a = st.anchors[i].t_sec;
        double t1a = st.anchors[i + 1].t_sec;
        if (t_mouse >= t0a && t_mouse <= t1a) {
          float ax0 = std::max(plot_x0, plot_x0 + float((t0a - st.tm_t0) / st.tm_span) * plot_w);
          float ax1 = std::min(plot_x1, plot_x0 + float((t1a - st.tm_t0) / st.tm_span) * plot_w);
          dl->AddRectFilled(ImVec2(ax0, plot_y0), ImVec2(ax1, plot_y1), IM_COL32(255, 210, 70, 34));

          float ay = std::max(plot_y0 + 18.0f, std::min(plot_y1 - 18.0f, mpos.y));
          ImU32 acol = IM_COL32(255, 220, 85, 240);
          dl->AddLine(ImVec2(ax0, ay), ImVec2(ax1, ay), acol, 2.0f);
          // Arrow heads
          dl->AddTriangleFilled(ImVec2(ax0, ay), ImVec2(ax0 + 7.0f, ay - 4.0f),
                                ImVec2(ax0 + 7.0f, ay + 4.0f), acol);
          dl->AddTriangleFilled(ImVec2(ax1, ay), ImVec2(ax1 - 7.0f, ay - 4.0f),
                                ImVec2(ax1 - 7.0f, ay + 4.0f), acol);

          double dt = t1a - t0a;
          std::string dt_str = format_delta_time(dt, st.time_unit);
          char badge[96];
          std::snprintf(badge, sizeof(badge), "A%zu-A%zu: %s (%.1f Hz)",
                        i + 1, i + 2, dt_str.c_str(), dt > 1e-12 ? 1.0 / dt : 0.0);
          ImVec2 tsz = ImGui::CalcTextSize(badge);
          float bx = std::max(plot_x0 + 4.0f, std::min(plot_x1 - tsz.x - 12.0f, 0.5f * (ax0 + ax1 - tsz.x) - 5.0f));
          float by = std::max(plot_y0 + 4.0f, ay - tsz.y - 10.0f);
          dl->AddRectFilled(ImVec2(bx, by), ImVec2(bx + tsz.x + 10.0f, by + tsz.y + 6.0f),
                            IM_COL32(18, 24, 36, 235), 4.0f);
          dl->AddRect(ImVec2(bx, by), ImVec2(bx + tsz.x + 10.0f, by + tsz.y + 6.0f), acol, 4.0f);
          dl->AddText(ImVec2(bx + 5.0f, by + 3.0f), IM_COL32(255, 235, 130, 255), badge);
          break;
        }
      }
    }

    // Draw all anchors
    for (size_t i = 0; i < st.anchors.size(); ++i) {
      const auto& a = st.anchors[i];
      if (a.t_sec < st.tm_t0 || a.t_sec > st.tm_t0 + st.tm_span) continue;
      float ax = plot_x0 + float((a.t_sec - st.tm_t0) / st.tm_span) * plot_w;
      bool hi = (static_cast<int>(i) == hover_anchor || static_cast<int>(i) == st.dragging_anchor_idx);
      ImU32 col = hi ? IM_COL32(255, 245, 130, 255)
                     : (a.snapped ? IM_COL32(95, 230, 255, 230) : IM_COL32(255, 195, 65, 220));
      dl->AddLine(ImVec2(ax, plot_y0), ImVec2(ax, plot_y1), col, hi ? 2.4f : 1.6f);

      char abuf[32];
      std::snprintf(abuf, sizeof(abuf), "A%zu", i + 1);
      ImVec2 tsz = ImGui::CalcTextSize(abuf);
      dl->AddRectFilled(ImVec2(ax - 2.0f, plot_y0), ImVec2(ax + tsz.x + 6.0f, plot_y0 + tsz.y + 3.0f),
                        IM_COL32(20, 26, 38, 225), 2.0f);
      dl->AddText(ImVec2(ax + 2.0f, plot_y0 + 1.0f), col, abuf);
    }

    if (hover_pe) {
      const auto& p = hover_pe->pkt;
      std::string ts_str = format_time(samples_to_us(p.t_start, eng.store().fs_hz()) * 1e-6, st.time_unit);
      std::string dur_str = format_delta_time(samples_to_us(p.t_end - p.t_start, eng.store().fs_hz()) * 1e-6, st.time_unit);
      ImGui::BeginTooltip();
      ImGui::Text("#%llu  %s  Ch %d (%d MHz)  RSSI %.1f dBm",
                  (unsigned long long)p.id, phy_name(p.phy), p.rf_ch, 2402 + p.rf_ch, p.rssi_dbm);
      ImGui::Text("Start: %s  |  Dur: %s  |  CRC: %s",
                  ts_str.c_str(), dur_str.c_str(), p.crc_ok ? "OK" : "ERR");
      ImGui::EndTooltip();
    }

    dl->PopClipRect();
  });

  ImGui::EndChild();

  // Right side: Anchor timestamps & consecutive delta-t list
  ImGui::SameLine(0, 6);
  ImGui::BeginChild("rf_anchors_panel", ImVec2(panel_w, avail.y), true);
  ImGui::TextColored(ImVec4(1.0f, 0.85f, 0.35f, 1.0f), "Anchors (%zu) [%s]",
                     st.anchors.size(), time_unit_label(st.time_unit));
  ImGui::Separator();

  if (st.anchors.empty()) {
    ImGui::TextDisabled("No anchors placed.");
    ImGui::TextWrapped("Click '+ Anchor' or Alt+Click on the RF timeline to add edge-snapped anchors.");
  } else {
    int del_idx = -1;
    for (size_t i = 0; i < st.anchors.size(); ++i) {
      const auto& a = st.anchors[i];
      ImGui::PushID(int(a.id));
      std::string t_str = format_time(a.t_sec, st.time_unit);
      ImVec4 col = a.snapped ? ImVec4(0.40f, 0.90f, 1.0f, 1.0f) : ImVec4(1.0f, 0.82f, 0.35f, 1.0f);
      ImGui::TextColored(col, "A%zu", i + 1);
      ImGui::SameLine(0, 4);
      ImGui::TextUnformatted(t_str.c_str());
      if (a.snapped && ImGui::IsItemHovered()) {
        ImGui::SetTooltip("Snapped to pkt #%llu (%s)",
                          (unsigned long long)a.snap_pkt_id, a.snap_is_end ? "end" : "start");
      }
      ImGui::SameLine(panel_w - 30.0f);
      if (ImGui::SmallButton("x")) del_idx = static_cast<int>(i);
      ImGui::PopID();

      if (i + 1 < st.anchors.size()) {
        double dt = st.anchors[i + 1].t_sec - a.t_sec;
        std::string dt_s = format_delta_time(dt, st.time_unit);
        ImGui::TextDisabled("  dt: %s", dt_s.c_str());
      }
    }
    if (del_idx >= 0) st.anchors.erase(st.anchors.begin() + del_idx);
  }

  ImGui::EndChild();
  ImGui::End();
}

}  // namespace rta::ui
