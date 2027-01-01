#include "ui/app_ui.h"
#include "ui/theme.h"
#include "imgui.h"
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <vector>

namespace rta::ui {

namespace {

bool icontains(const std::string& hay, const char* needle) {
  if (!needle || !needle[0]) return true;
  size_t nl = std::strlen(needle);
  if (hay.size() < nl) return false;
  for (size_t i = 0; i + nl <= hay.size(); ++i) {
    bool ok = true;
    for (size_t k = 0; k < nl; ++k) {
      if (std::tolower(static_cast<unsigned char>(hay[i + k])) !=
          std::tolower(static_cast<unsigned char>(needle[k]))) {
        ok = false;
        break;
      }
    }
    if (ok) return true;
  }
  return false;
}

}  // namespace

void draw_overview_window(Engine& eng, UiState& st) {
  if (!ImGui::Begin("Protocol Overview (BLE / BR-EDR)")) {
    ImGui::End();
    return;
  }

  // Category tabs
  const char* tabs[] = {"All", "BLE", "BR/EDR", "Adv", "Data", "Errors"};
  for (int i = 0; i < 6; ++i) {
    if (i > 0) ImGui::SameLine(0, 3);
    bool active = (st.ov_tab == i);
    if (active) ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.18f, 0.36f, 0.58f, 1.0f));
    if (ImGui::SmallButton(tabs[i])) st.ov_tab = i;
    if (active) ImGui::PopStyleColor();
  }

  ImGui::SameLine(0, 12);
  ImGui::SetNextItemWidth(170);
  ImGui::InputTextWithHint("##flt", "Filter proto / AA / LAP / info...", st.filter_text, sizeof(st.filter_text));
  ImGui::SameLine();
  ImGui::SetNextItemWidth(58);
  ImGui::InputInt("Ch##fch", &st.filter_ch, 0, 0);
  if (st.filter_ch < -1) st.filter_ch = -1;
  if (st.filter_ch > 78) st.filter_ch = 78;
  if (ImGui::IsItemHovered()) ImGui::SetTooltip("RF channel 0..78 (-1 = all)");
  ImGui::SameLine();
  ImGui::Checkbox("CRC OK", &st.filter_crc_only);
  ImGui::SameLine();
  ImGui::Checkbox("Follow", &st.follow_tail);
  ImGui::SameLine();
  if (ImGui::SmallButton("Pin M1") && st.selected_id != 0) {
    PacketEntry pe;
    if (eng.store().get_by_id(st.selected_id, pe)) {
      st.m1_id = pe.pkt.id;
      st.has_m1 = true;
      st.m1_sec = samples_to_us(pe.pkt.t_start) * 1e-6;
    }
  }
  ImGui::SameLine();
  if (ImGui::SmallButton("Reset##flt")) {
    st.ov_tab = 0;
    st.filter_text[0] = '\0';
    st.filter_ch = -1;
    st.filter_crc_only = false;
  }

  // Build filtered index list under shared read lock (fast!)
  static std::vector<size_t> indices;
  indices.clear();

  eng.store().with_read_lock([&](const std::vector<PacketEntry>& pkts) {
    indices.reserve(pkts.size());
    for (size_t i = 0; i < pkts.size(); ++i) {
      const auto& e = pkts[i];
      const auto& p = e.pkt;
      if (st.ov_tab == 1 && p.kind != PktKind::LE) continue;
      if (st.ov_tab == 2 && p.kind != PktKind::BREDR) continue;
      if (st.ov_tab == 3 && !(p.kind == PktKind::LE && p.aa == uint32_t(kBleAdvAA))) continue;
      if (st.ov_tab == 4 && (p.kind == PktKind::LE && p.aa == uint32_t(kBleAdvAA))) continue;
      if (st.ov_tab == 5 && p.status == PktStatus::Ok) continue;
      if (st.filter_ch >= 0 && p.rf_ch != st.filter_ch) continue;
      if (st.filter_crc_only && !p.crc_ok) continue;

      if (st.filter_text[0]) {
        const std::string& proto = (e.has_ws && !e.ws.protocol.empty()) ? e.ws.protocol : p.type_name;
        const std::string& info  = (e.has_ws && !e.ws.info.empty()) ? e.ws.info : p.summary;
        char idbuf[24];
        if (p.kind == PktKind::LE) std::snprintf(idbuf, sizeof(idbuf), "%08X", p.aa);
        else                       std::snprintf(idbuf, sizeof(idbuf), "%06X", p.lap);
        if (!icontains(proto, st.filter_text) &&
            !icontains(info, st.filter_text) &&
            !icontains(p.type_name, st.filter_text) &&
            !icontains(idbuf, st.filter_text)) {
          continue;
        }
      }
      indices.push_back(i);
    }

    ImGuiTableFlags flags = ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY |
                            ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersOuter |
                            ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_SizingFixedFit;

    if (ImGui::BeginTable("OverviewTable", 11, flags)) {
      ImGui::TableSetupScrollFreeze(0, 1);
      ImGui::TableSetupColumn("#",        ImGuiTableColumnFlags_WidthFixed, 54);
      ImGui::TableSetupColumn("Time (s)", ImGuiTableColumnFlags_WidthFixed, 82);
      ImGui::TableSetupColumn("dt (ms)",  ImGuiTableColumnFlags_WidthFixed, 64);
      ImGui::TableSetupColumn("PHY",      ImGuiTableColumnFlags_WidthFixed, 58);
      ImGui::TableSetupColumn("Ch/MHz",   ImGuiTableColumnFlags_WidthFixed, 70);
      ImGui::TableSetupColumn("RSSI",     ImGuiTableColumnFlags_WidthFixed, 52);
      ImGui::TableSetupColumn("AA / LAP", ImGuiTableColumnFlags_WidthFixed, 80);
      ImGui::TableSetupColumn("Proto",    ImGuiTableColumnFlags_WidthFixed, 66);
      ImGui::TableSetupColumn("Len",      ImGuiTableColumnFlags_WidthFixed, 42);
      ImGui::TableSetupColumn("CRC",      ImGuiTableColumnFlags_WidthFixed, 42);
      ImGui::TableSetupColumn("Wireshark Info / Summary", ImGuiTableColumnFlags_WidthStretch);
      ImGui::TableHeadersRow();

      // Auto-disengage Follow if user scrolls up manually
      if (ImGui::IsWindowHovered() && ImGui::GetIO().MouseWheel > 0.0f) {
        st.follow_tail = false;
      }

      ImGuiListClipper clipper;
      clipper.Begin(int(indices.size()));
      while (clipper.Step()) {
        for (int row = clipper.DisplayStart; row < clipper.DisplayEnd; ++row) {
          size_t idx = indices[size_t(row)];
          const auto& e = pkts[idx];
          const auto& p = e.pkt;
          bool selected = (p.id == st.selected_id);
          bool is_m1 = (st.has_m1 && p.id == st.m1_id);

          ImGui::TableNextRow();
          ImGui::TableSetBgColor(ImGuiTableBgTarget_RowBg1, row_tint_u32(p, is_m1));

          // Col 0: #
          ImGui::TableNextColumn();
          char row_lbl[32];
          std::snprintf(row_lbl, sizeof(row_lbl), "%llu", (unsigned long long)p.id);
          if (ImGui::Selectable(row_lbl, selected,
                                ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowOverlap)) {
            st.selected_id = p.id;
            st.follow_tail = false;
            st.hl_pos = -1;
            st.hl_size = 0;
            // Center Instant Timing on selected packet if outside window
            double t = samples_to_us(p.t_start) * 1e-6;
            if (t < st.tm_t0 || t > st.tm_t0 + st.tm_span) {
              st.tm_live_edge = false;
              st.tm_t0 = std::max(0.0, t - 0.5 * st.tm_span);
            }
          }

          // Col 1: Time (s)
          ImGui::TableNextColumn();
          double t_s = samples_to_us(p.t_start) * 1e-6;
          ImGui::Text("%.6f", t_s);

          // Col 2: dt (ms)
          ImGui::TableNextColumn();
          double dt_ms = 0.0;
          if (row > 0) {
            double prev_s = samples_to_us(pkts[indices[size_t(row - 1)]].pkt.t_start) * 1e-6;
            dt_ms = (t_s - prev_s) * 1000.0;
          }
          ImGui::Text("%.3f", dt_ms);

          // Col 3: PHY pill
          ImGui::TableNextColumn();
          draw_phy_pill(p.phy);

          // Col 4: Ch/MHz
          ImGui::TableNextColumn();
          if (p.rf_ch >= 0) ImGui::Text("%2d (%d)", p.rf_ch, 2402 + p.rf_ch);
          else              ImGui::TextUnformatted("--");

          // Col 5: RSSI
          ImGui::TableNextColumn();
          ImGui::Text("%.0f", p.rssi_dbm);

          // Col 6: AA / LAP
          ImGui::TableNextColumn();
          if (p.kind == PktKind::LE) ImGui::Text("%08X", p.aa);
          else                       ImGui::Text("%06X", p.lap);

          // Col 7: Wireshark Proto
          ImGui::TableNextColumn();
          const char* proto = (e.has_ws && !e.ws.protocol.empty()) ? e.ws.protocol.c_str()
                                                                   : p.type_name.c_str();
          ImGui::TextUnformatted(proto);

          // Col 8: Len
          ImGui::TableNextColumn();
          ImGui::Text("%zu", p.bytes.size());

          // Col 9: CRC status
          ImGui::TableNextColumn();
          ImGui::PushStyleColor(ImGuiCol_Text, status_color_u32(p.status));
          ImGui::TextUnformatted(p.crc_ok ? "OK" : (p.status == PktStatus::CrcError ? "ERR" : "--"));
          ImGui::PopStyleColor();

          // Col 10: Info
          ImGui::TableNextColumn();
          const std::string& info = (e.has_ws && !e.ws.info.empty()) ? e.ws.info : p.summary;
          if (e.has_ws && e.ws.malformed) {
            ImGui::TextColored(ImVec4(1.0f, 0.5f, 0.3f, 1.0f), "[!] %s", info.c_str());
          } else {
            ImGui::TextUnformatted(info.c_str());
          }
        }
      }

      if (st.follow_tail && !indices.empty()) {
        ImGui::SetScrollHereY(1.0f);
      }
      ImGui::EndTable();
    }
  });

  ImGui::End();
}

}  // namespace rta::ui
