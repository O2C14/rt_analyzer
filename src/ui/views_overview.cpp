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

  const char* tabs[] = {"All", "BLE", "BR/EDR", "Adv", "Data", "Errors"};
  for (int i = 0; i < 6; ++i) {
    if (i > 0) ImGui::SameLine(0, 3);
    bool active = (st.ov_tab == i);
    if (active) ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.18f, 0.36f, 0.58f, 1.0f));
    if (ImGui::SmallButton(tabs[i])) st.ov_tab = i;
    if (active) ImGui::PopStyleColor();
  }

  ImGui::SameLine(0, 8);
  ImGui::SetNextItemWidth(145);
  ImGui::InputTextWithHint("##flt", "Filter proto/AA/LAP/info", st.filter_text, sizeof(st.filter_text));
  ImGui::SameLine();
  ImGui::SetNextItemWidth(48);
  ImGui::InputInt("Ch##fch", &st.filter_ch, 0, 0);
  if (st.filter_ch < -1) st.filter_ch = -1;
  if (st.filter_ch > 78) st.filter_ch = 78;
  if (ImGui::IsItemHovered()) ImGui::SetTooltip("RF channel 0..78 (-1 = all)");
  ImGui::SameLine();
  ImGui::Checkbox("Follow", &st.follow_tail);
  ImGui::SameLine();
  if (ImGui::SmallButton("Pin M1") && st.selected_id != 0) {
    PacketEntry pe;
    if (eng.store().get_by_id(st.selected_id, pe)) {
      st.m1_id = pe.pkt.id;
      st.has_m1 = true;
      st.m1_sec = samples_to_us(pe.pkt.t_start, eng.store().fs_hz()) * 1e-6;
    }
  }
  ImGui::SameLine();
  if (ImGui::SmallButton("Reset##flt")) {
    st.ov_tab = 0;
    st.filter_text[0] = '\0';
    st.filter_ch = -1;
    st.filter_crc_only = false;
  }

  static std::vector<size_t> indices;
  indices.clear();

  eng.store().with_read_lock([&](const std::vector<PacketEntry>& pkts) {
    indices.reserve(pkts.size());
    int selected_row = -1;
    for (size_t i = 0; i < pkts.size(); ++i) {
      const auto& e = pkts[i];
      const auto& p = e.pkt;
      if (!packet_visible_global(p, st)) continue;
      if (st.ov_tab == 1 && p.kind != PktKind::LE) continue;
      if (st.ov_tab == 2 && p.kind != PktKind::BREDR) continue;
      if (st.ov_tab == 3 && !(p.kind == PktKind::LE && p.aa == uint32_t(kBleAdvAA))) continue;
      if (st.ov_tab == 4 && (p.kind == PktKind::LE && p.aa == uint32_t(kBleAdvAA))) continue;
      if (st.ov_tab == 5 && p.status == PktStatus::Ok) continue;
      if (st.filter_ch >= 0 && p.rf_ch != st.filter_ch) continue;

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
      if (p.id == st.selected_id) selected_row = static_cast<int>(indices.size());
      indices.push_back(i);
    }

    ImGuiTableFlags flags = ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY |
                            ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersOuter |
                            ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_SizingFixedFit;

    char t_hdr[32], dt_hdr[32];
    std::snprintf(t_hdr, sizeof(t_hdr), "Time (%s)", time_unit_label(st.time_unit));
    std::snprintf(dt_hdr, sizeof(dt_hdr), "dt (%s)", time_unit_label(st.time_unit));

    if (ImGui::BeginTable("OverviewTable", 11, flags)) {
      ImGui::TableSetupScrollFreeze(0, 1);
      ImGui::TableSetupColumn("#",        ImGuiTableColumnFlags_WidthFixed, 46);
      ImGui::TableSetupColumn(t_hdr,      ImGuiTableColumnFlags_WidthFixed, 86);
      ImGui::TableSetupColumn(dt_hdr,     ImGuiTableColumnFlags_WidthFixed, 72);
      ImGui::TableSetupColumn("PHY",      ImGuiTableColumnFlags_WidthFixed, 56);
      ImGui::TableSetupColumn("Ch/MHz",   ImGuiTableColumnFlags_WidthFixed, 66);
      ImGui::TableSetupColumn("RSSI",     ImGuiTableColumnFlags_WidthFixed, 44);
      ImGui::TableSetupColumn("AA / LAP", ImGuiTableColumnFlags_WidthFixed, 72);
      ImGui::TableSetupColumn("Proto",    ImGuiTableColumnFlags_WidthFixed, 62);
      ImGui::TableSetupColumn("Len",      ImGuiTableColumnFlags_WidthFixed, 38);
      ImGui::TableSetupColumn("CRC",      ImGuiTableColumnFlags_WidthFixed, 34);
      ImGui::TableSetupColumn("Info",     ImGuiTableColumnFlags_WidthStretch);
      ImGui::TableHeadersRow();

      // Jump & scroll to selected row when requested by a timing view click!
      if (st.scroll_to_selected) {
        if (selected_row >= 0) {
          float row_h = ImGui::GetTextLineHeightWithSpacing();
          float target_y = std::max(0.0f, float(selected_row) * row_h - ImGui::GetWindowHeight() * 0.35f);
          ImGui::SetScrollY(target_y);
        }
        st.scroll_to_selected = false;
      }

      ImGuiListClipper clipper;
      clipper.Begin(int(indices.size()));
      while (clipper.Step()) {
        for (int row = clipper.DisplayStart; row < clipper.DisplayEnd; ++row) {
          const auto& e = pkts[indices[size_t(row)]];
          const auto& p = e.pkt;
          bool selected = (p.id == st.selected_id);
          bool is_m1 = (st.has_m1 && p.id == st.m1_id);

          ImGui::TableNextRow();
          if (selected) {
            ImGui::TableSetBgColor(ImGuiTableBgTarget_RowBg1, IM_COL32(34, 96, 152, 220));
          } else {
            ImGui::TableSetBgColor(ImGuiTableBgTarget_RowBg1, row_tint_u32(p, is_m1));
          }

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
            double t = samples_to_us(p.t_start, eng.store().fs_hz()) * 1e-6;
            if (t < st.tm_t0 || t > st.tm_t0 + st.tm_span) {
              st.tm_live_edge = false;
              st.tm_t0 = std::max(0.0, t - 0.5 * st.tm_span);
            }
          }

          // Col 1: Time
          ImGui::TableNextColumn();
          double t_s = samples_to_us(p.t_start, eng.store().fs_hz()) * 1e-6;
          std::string t_str = format_time(t_s, st.time_unit);
          ImGui::TextUnformatted(t_str.c_str());

          // Col 2: dt
          ImGui::TableNextColumn();
          double dt_s = 0.0;
          if (row > 0) {
            double prev_s = samples_to_us(pkts[indices[size_t(row - 1)]].pkt.t_start, eng.store().fs_hz()) * 1e-6;
            dt_s = t_s - prev_s;
          }
          std::string dt_str = format_delta_time(dt_s, st.time_unit);
          ImGui::TextUnformatted(dt_str.c_str());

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

          // Col 10: Enc badge + Info
          ImGui::TableNextColumn();
          if (p.enc_state == EncState::Encrypted) {
            ImGui::TextColored(ImVec4(1.0f, 0.72f, 0.20f, 1.0f), "[Enc]");
            ImGui::SameLine(0, 4);
          } else if (p.enc_state == EncState::Decrypted) {
            ImGui::TextColored(ImVec4(0.30f, 0.95f, 0.45f, 1.0f), "[Dec]");
            ImGui::SameLine(0, 4);
          }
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
