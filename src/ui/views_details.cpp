#include "ui/app_ui.h"
#include "imgui.h"
#include <algorithm>
#include <cstdio>
#include <string>

namespace rta::ui {

namespace {

void draw_ws_node(const WsNode& node, UiState& st, int depth, int& uid) {
  // Skip internal geninfo wrapper at top level
  if (depth == 1 && (node.name == "geninfo" || node.name == "frame")) return;

  ImGuiTreeNodeFlags flags = ImGuiTreeNodeFlags_SpanAvailWidth | ImGuiTreeNodeFlags_OpenOnArrow;
  if (node.children.empty()) flags |= ImGuiTreeNodeFlags_Leaf | ImGuiTreeNodeFlags_NoTreePushOnOpen;
  if (node.is_proto && depth == 1) flags |= ImGuiTreeNodeFlags_DefaultOpen;

  bool is_sel = (node.pos >= 0 && node.size > 0 && node.pos == st.hl_pos && node.size == st.hl_size &&
                 node.show == st.hl_label);
  if (is_sel) flags |= ImGuiTreeNodeFlags_Selected;

  bool is_err = (node.name == "_ws.malformed" || node.name == "malformed");
  if (is_err) ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(1.0f, 0.42f, 0.35f, 1.0f));
  else if (node.is_proto) ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(0.55f, 0.84f, 1.0f, 1.0f));

  ImGui::PushID(uid++);
  bool open = ImGui::TreeNodeEx("##n", flags, "%s", node.show.c_str());
  if (ImGui::IsItemClicked() && !ImGui::IsItemToggledOpen()) {
    if (node.pos >= 0 && node.size > 0) {
      st.hl_pos = node.pos;
      st.hl_size = node.size;
      st.hl_label = node.show;
    } else {
      st.hl_pos = -1;
      st.hl_size = 0;
      st.hl_label.clear();
    }
  }
  ImGui::PopID();

  if (is_err || node.is_proto) ImGui::PopStyleColor();

  if (!node.children.empty() && open) {
    for (const auto& ch : node.children) {
      draw_ws_node(ch, st, depth + 1, uid);
    }
    ImGui::TreePop();
  }
}

}  // namespace

void draw_details_and_hex_windows(Engine& eng, UiState& st) {
  PacketEntry pe;
  bool has_pkt = (st.selected_id != 0) && eng.store().get_by_id(st.selected_id, pe);

  // 1. Wireshark Protocol Details Tree
  if (ImGui::Begin("Packet Details (Wireshark Dissector)")) {
    if (!has_pkt) {
      ImGui::TextDisabled("Select any packet in Overview or Instant Timing to inspect Wireshark protocol layers.");
    } else {
      const auto& p = pe.pkt;
      ImGui::Text("Packet #%llu  |  %s  |  RF Ch %d (%d MHz)  |  RSSI %.1f dBm  |  SNR %.1f dB  |  CFO %.0f Hz  |  %.1f ppm",
                  (unsigned long long)p.id, phy_name(p.phy), p.rf_ch, 2402 + p.rf_ch,
                  p.rssi_dbm, p.snr_db, p.cfo_hz, p.timing_ppm);
      if (p.evm_pct > 0.0f) {
        ImGui::SameLine();
        ImGui::TextColored(ImVec4(0.96f, 0.78f, 0.25f, 1.0f), " | EVM %.2f%%", p.evm_pct);
      }
      ImGui::Separator();

      if (pe.has_ws && pe.ws.tree) {
        int uid = 0;
        for (const auto& ch : pe.ws.tree->children) {
          draw_ws_node(ch, st, 1, uid);
        }
      } else {
        ImGui::TextDisabled("Wireshark dissection pending (or disabled). Baseband summary:");
        ImGui::TextWrapped("%s", p.summary.c_str());
      }
    }
  }
  ImGui::End();

  // 2. Synchronized Hex / ASCII / Bit Inspector
  if (ImGui::Begin("Raw Hex / ASCII / Bit Inspector")) {
    if (!has_pkt) {
      ImGui::TextDisabled("No packet selected.");
    } else {
      // Display pcap_data (matches exact Wireshark PDML pos/size!)
      const auto& buf = !pe.pkt.pcap_data.empty() ? pe.pkt.pcap_data : pe.pkt.bytes;
      ImGui::Text("Frame: %zu B (DLT %u)", buf.size(), pe.pkt.dlt);
      if (st.hl_pos >= 0 && st.hl_size > 0) {
        ImGui::SameLine(0, 12);
        ImGui::TextColored(ImVec4(0.45f, 0.85f, 1.0f, 1.0f), "Selected: [%d..%d) (%d B)",
                           st.hl_pos, st.hl_pos + st.hl_size, st.hl_size);
      }
      ImGui::SameLine(0, 12);
      if (ImGui::SmallButton("Copy Hex")) {
        std::string hex;
        hex.reserve(buf.size() * 3);
        char hb[4];
        for (size_t i = 0; i < buf.size(); ++i) {
          std::snprintf(hb, sizeof(hb), i ? " %02X" : "%02X", buf[i]);
          hex += hb;
        }
        ImGui::SetClipboardText(hex.c_str());
      }
      ImGui::Separator();

      ImGui::BeginChild("HexScroll", ImVec2(0, -24), false);
      const size_t n = buf.size();
      for (size_t off = 0; off < n; off += 16) {
        ImGui::TextDisabled("%04zX:", off);
        for (size_t k = 0; k < 16; ++k) {
          ImGui::SameLine(0, k == 8 ? 10.0f : 4.0f);
          size_t idx = off + k;
          if (idx < n) {
            bool hl = (st.hl_pos >= 0 && int(idx) >= st.hl_pos && int(idx) < st.hl_pos + st.hl_size);
            if (hl) ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(1.0f, 0.85f, 0.25f, 1.0f));
            ImGui::Text("%02X", buf[idx]);
            if (hl) ImGui::PopStyleColor();
            if (ImGui::IsItemClicked()) {
              st.hl_pos = int(idx);
              st.hl_size = 1;
              st.hl_label = "Byte";
            }
          } else {
            ImGui::TextUnformatted("  ");
          }
        }
        ImGui::SameLine(0, 12.0f);
        char asc[17];
        for (size_t k = 0; k < 16; ++k) {
          size_t idx = off + k;
          if (idx < n) {
            uint8_t c = buf[idx];
            asc[k] = (c >= 32 && c < 127) ? char(c) : '.';
          } else {
            asc[k] = ' ';
          }
        }
        asc[16] = '\0';
        ImGui::TextDisabled("|%s|", asc);
      }
      ImGui::EndChild();

      // Bottom binary Bit Inspector bar
      ImGui::Separator();
      if (st.hl_pos >= 0 && st.hl_pos < int(buf.size())) {
        uint8_t b = buf[size_t(st.hl_pos)];
        ImGui::Text("Byte[%d] = 0x%02X (%u)  |  Bits (MSB..LSB): %d%d%d%d %d%d%d%d",
                    st.hl_pos, b, b,
                    (b >> 7) & 1, (b >> 6) & 1, (b >> 5) & 1, (b >> 4) & 1,
                    (b >> 3) & 1, (b >> 2) & 1, (b >> 1) & 1, b & 1);
      } else {
        ImGui::TextDisabled("Click any field in Packet Details or byte above to inspect bits.");
      }
    }
  }
  ImGui::End();
}

}  // namespace rta::ui
