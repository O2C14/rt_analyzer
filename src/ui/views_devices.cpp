#include "ui/app_ui.h"
#include "proto/bt_crypto.h"
#include "imgui.h"
#include "implot.h"
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

namespace rta::ui {

void draw_devices_window(Engine& eng, UiState& st) {
  if (!ImGui::Begin("Devices, Links & Channels")) {
    ImGui::End();
    return;
  }

  if (st.key_file_path[0] == '\0') {
    std::snprintf(st.key_file_path, sizeof(st.key_file_path), "%s", eng.key_store().last_path().c_str());
  }

  if (ImGui::BeginTabBar("DevTabs")) {
    // Tab 1: Active Links (BLE connections + Classic piconets)
    if (ImGui::BeginTabItem("Active Links")) {
      ImGui::SetNextItemWidth(120);
      ImGui::InputTextWithHint("##addaa", "AA[:CRCInit]", st.add_aa_hex, sizeof(st.add_aa_hex));
      ImGui::SameLine();
      if (ImGui::SmallButton("Add AA") && st.add_aa_hex[0]) {
        std::string s = st.add_aa_hex;
        auto colon = s.find(':');
        uint32_t aa = uint32_t(std::strtoul(s.substr(0, colon).c_str(), nullptr, 16));
        int64_t ci = (colon != std::string::npos) ? int64_t(std::strtoul(s.substr(colon + 1).c_str(), nullptr, 16)) : -1;
        if (aa != 0) eng.add_le_aa(aa, ci);
        st.add_aa_hex[0] = '\0';
      }
      ImGui::SameLine(0, 8);
      ImGui::SetNextItemWidth(100);
      ImGui::InputTextWithHint("##addlap", "LAP[:UAP]", st.add_lap_hex, sizeof(st.add_lap_hex));
      ImGui::SameLine();
      if (ImGui::SmallButton("Add LAP") && st.add_lap_hex[0]) {
        std::string s = st.add_lap_hex;
        auto colon = s.find(':');
        uint32_t lap = uint32_t(std::strtoul(s.substr(0, colon).c_str(), nullptr, 16));
        int uap = (colon != std::string::npos) ? int(std::strtoul(s.substr(colon + 1).c_str(), nullptr, 16)) : -1;
        if (lap != 0) eng.add_bredr_lap(lap, uap);
        st.add_lap_hex[0] = '\0';
      }

      auto links = eng.links();
      if (ImGui::BeginTable("LinksTbl", 6, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY)) {
        ImGui::TableSetupColumn("Link");
        ImGui::TableSetupColumn("PHY", ImGuiTableColumnFlags_WidthFixed, 54);
        ImGui::TableSetupColumn("Enc", ImGuiTableColumnFlags_WidthFixed, 44);
        ImGui::TableSetupColumn("Pkts", ImGuiTableColumnFlags_WidthFixed, 48);
        ImGui::TableSetupColumn("OK%", ImGuiTableColumnFlags_WidthFixed, 48);
        ImGui::TableSetupColumn("Endpoints / Key");
        ImGui::TableHeadersRow();
        for (size_t i = 0; i < links.size(); ++i) {
          const auto& l = links[i];
          ImGui::PushID(int(i));
          ImGui::TableNextRow();
          ImGui::TableNextColumn(); ImGui::TextUnformatted(l.name.c_str());
          ImGui::TableNextColumn(); ImGui::TextUnformatted(l.phy.c_str());
          ImGui::TableNextColumn();
          if (l.enc_state == EncState::Encrypted)
            ImGui::TextColored(ImVec4(1.0f, 0.72f, 0.20f, 1.0f), "Enc");
          else if (l.enc_state == EncState::Decrypted)
            ImGui::TextColored(ImVec4(0.30f, 0.95f, 0.45f, 1.0f), "Dec");
          else if (l.enc_state == EncState::Plaintext)
            ImGui::TextColored(ImVec4(0.55f, 0.85f, 1.0f, 1.0f), "Plain");
          else
            ImGui::TextDisabled("--");
          ImGui::TableNextColumn(); ImGui::Text("%llu", (unsigned long long)l.pkts);
          ImGui::TableNextColumn();
          double pct = l.pkts ? (100.0 * double(l.pkts_ok) / double(l.pkts)) : 0.0;
          ImGui::Text("%.0f%%", pct);
          ImGui::TableNextColumn();
          if (ImGui::SmallButton("Key")) {
            if (l.kind == PktKind::LE) {
              std::snprintf(st.key_target, sizeof(st.key_target), "0x%08X", l.aa);
              st.key_type_idx = l.has_enc_params ? 0 : 1;
            } else {
              std::snprintf(st.key_target, sizeof(st.key_target), "0x%06X", l.lap);
              st.key_type_idx = 2;
            }
            st.key_status_msg = std::string("Selected target ") + st.key_target + " -> open Keys & Decryption tab";
          }
          ImGui::SameLine(0, 6);
          if (!l.central.empty()) ImGui::Text("%s -> %s", l.central.c_str(), l.peripheral.c_str());
          else if (l.kind == PktKind::LE) ImGui::Text("CI=0x%06X%s", l.crc_init, l.has_enc_params ? " [SKD]" : "");
          else ImGui::Text("LAP=0x%06X", l.lap);
          ImGui::PopID();
        }
        ImGui::EndTable();
      }
      ImGui::EndTabItem();
    }

    // Tab 2: Discovered Devices
    if (ImGui::BeginTabItem("Devices")) {
      auto devs = eng.devices();
      if (ImGui::BeginTable("DevsTbl", 5, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY)) {
        ImGui::TableSetupColumn("Address", ImGuiTableColumnFlags_WidthFixed, 125);
        ImGui::TableSetupColumn("Type", ImGuiTableColumnFlags_WidthFixed, 48);
        ImGui::TableSetupColumn("Name");
        ImGui::TableSetupColumn("RSSI", ImGuiTableColumnFlags_WidthFixed, 46);
        ImGui::TableSetupColumn("Pkts", ImGuiTableColumnFlags_WidthFixed, 48);
        ImGui::TableHeadersRow();
        for (const auto& d : devs) {
          ImGui::TableNextRow();
          ImGui::TableNextColumn(); ImGui::TextUnformatted(d.addr.c_str());
          ImGui::TableNextColumn(); ImGui::TextUnformatted(d.addr_type.c_str());
          ImGui::TableNextColumn(); ImGui::TextUnformatted(d.name.empty() ? "--" : d.name.c_str());
          ImGui::TableNextColumn(); ImGui::Text("%d", d.rssi_dbm);
          ImGui::TableNextColumn(); ImGui::Text("%llu", (unsigned long long)d.pkts);
        }
        ImGui::EndTable();
      }
      ImGui::EndTabItem();
    }

    // Tab 3: 79-Channel Activity + Live Multi-PHY Throughput
    if (ImGui::BeginTabItem("Channels & Throughput")) {
      ImVec2 av = ImGui::GetContentRegionAvail();
      float h = std::max(80.0f, av.y * 0.48f);

      auto chs = eng.store().channel_counts();
      float cx[79], cy[79];
      for (int i = 0; i < 79; ++i) { cx[i] = float(i); cy[i] = float(chs[size_t(i)]); }
      if (ImPlot::BeginPlot("79-Channel Activity (RF Ch 0..78)", ImVec2(-1, h), ImPlotFlags_NoMenus)) {
        ImPlot::SetupAxes("BT RF Channel", "Packets");
        ImPlot::SetupAxisLimits(ImAxis_X1, -1.0, 79.0, ImGuiCond_Always);
        ImPlot::PlotBars("Pkts", cx, cy, 79, 0.75);
        ImPlot::EndPlot();
      }

      auto tp = eng.store().throughput_history();
      if (!tp.empty() && ImPlot::BeginPlot("Multi-PHY Throughput (kB/s)", ImVec2(-1, h), ImPlotFlags_NoMenus)) {
        std::vector<double> tx(tp.size()), y_le2(tp.size()), y_edr2(tp.size()), y_edr3(tp.size());
        for (size_t i = 0; i < tp.size(); ++i) {
          tx[i] = tp[i].t_sec;
          y_le2[i] = tp[i].kbps[1];
          y_edr2[i] = tp[i].kbps[5];
          y_edr3[i] = tp[i].kbps[6];
        }
        ImPlot::SetupAxes("Time (s)", "kB/s");
        ImPlot::PlotLine("LE 2M", tx.data(), y_le2.data(), int(tp.size()));
        ImPlot::PlotLine("EDR 2M", tx.data(), y_edr2.data(), int(tp.size()));
        ImPlot::PlotLine("EDR 3M", tx.data(), y_edr3.data(), int(tp.size()));
        ImPlot::EndPlot();
      }
      ImGui::EndTabItem();
    }

    // Tab 4: Keys & Retroactive Decryption
    if (ImGui::BeginTabItem("Keys & Decryption")) {
      ImGui::SetNextItemWidth(-105.0f);
      ImGui::InputText("##kpath", st.key_file_path, sizeof(st.key_file_path));
      ImGui::SameLine();
      if (ImGui::SmallButton("Load")) {
        std::string kp(st.key_file_path);
        if (kp.size() >= 4 && kp.substr(kp.size() - 4) == ".tlv") {
          std::string msg;
          int n = eng.key_store().import_btstack_tlv(kp, &msg);
          st.key_status_msg = (n > 0) ? msg : ("TLV import failed: " + msg);
        } else {
          bool ok = eng.key_store().load_file(kp);
          st.key_status_msg = ok ? "Loaded keys.json" : "Key file not found / empty";
        }
      }
      ImGui::SameLine();
      if (ImGui::SmallButton("Save")) {
        bool ok = eng.key_store().save_file(st.key_file_path);
        st.key_status_msg = ok ? "Saved keys.json" : "Save failed";
      }

      ImGui::Separator();
      const char* ktypes[] = {"BLE_LTK (16B)", "BLE_SK_IV (16B+8B)", "BREDR_E0 (Kc')", "BREDR_AES_CCM (16B+13B)", "BREDR_LK (16B)"};
      ImGui::SetNextItemWidth(155);
      ImGui::Combo("Type##kt", &st.key_type_idx, ktypes, 5);
      ImGui::SameLine();
      ImGui::SetNextItemWidth(115);
      ImGui::InputTextWithHint("##ktgt", "0xAA/LAP/MAC/*", st.key_target, sizeof(st.key_target));

      ImGui::SetNextItemWidth(-1.0f);
      ImGui::InputTextWithHint("##khex", "Key hex (32 hex chars for 16B)", st.key_hex, sizeof(st.key_hex));

      if (st.key_type_idx == 1 || st.key_type_idx == 3) {
        ImGui::SetNextItemWidth(-1.0f);
        ImGui::InputTextWithHint("##kiv",
                                 st.key_type_idx == 1 ? "IV hex (8B = 16 hex chars, IVm||IVs)"
                                                      : "Nonce hex (13B = 26 hex chars)",
                                 st.key_iv_hex, sizeof(st.key_iv_hex));
      } else if (st.key_type_idx == 2) {
        ImGui::SetNextItemWidth(-1.0f);
        ImGui::InputTextWithHint("##kbd", "Optional Master BD_ADDR (AA:BB:CC:DD:EE:FF)",
                                 st.key_bdaddr_hex, sizeof(st.key_bdaddr_hex));
      }

      ImGui::SetNextItemWidth(130);
      ImGui::InputTextWithHint("##klbl", "Label (optional)", st.key_label, sizeof(st.key_label));
      ImGui::SameLine();
      if (ImGui::SmallButton("Add & Save")) {
        KeyEntry ke;
        ke.type = static_cast<KeyType>(st.key_type_idx);
        ke.target = st.key_target[0] ? st.key_target : "*";
        ke.label = st.key_label;
        bool ok = hex_to_bytes(st.key_hex, ke.key_bytes);
        if (ok && st.key_iv_hex[0]) ok = hex_to_bytes(st.key_iv_hex, ke.iv_bytes);
        if (ok && st.key_bdaddr_hex[0]) hex_to_bytes(st.key_bdaddr_hex, ke.bd_addr);
        if (!ok || ke.key_bytes.empty()) {
          st.key_status_msg = "Invalid hex key/IV";
        } else {
          eng.key_store().add_or_update(ke);
          eng.key_store().save_file(st.key_file_path);
          st.key_status_msg = "Added & saved key for " + ke.target;
          st.key_hex[0] = '\0';
        }
      }
      ImGui::SameLine();
      if (ImGui::SmallButton("Apply All Keys")) {
        auto rep = eng.apply_all_keys();
        st.key_status_msg = rep.note;
      }

      if (!st.key_status_msg.empty()) {
        ImGui::TextColored(ImVec4(0.45f, 0.92f, 1.0f, 1.0f), "%s", st.key_status_msg.c_str());
      }

      auto entries = eng.key_store().entries();
      if (ImGui::BeginTable("KeysTbl", 5, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY)) {
        ImGui::TableSetupColumn("Label", ImGuiTableColumnFlags_WidthFixed, 72);
        ImGui::TableSetupColumn("Type", ImGuiTableColumnFlags_WidthFixed, 72);
        ImGui::TableSetupColumn("Target", ImGuiTableColumnFlags_WidthFixed, 84);
        ImGui::TableSetupColumn("Key");
        ImGui::TableSetupColumn("Actions", ImGuiTableColumnFlags_WidthFixed, 108);
        ImGui::TableHeadersRow();
        for (const auto& k : entries) {
          ImGui::PushID(int(k.id));
          ImGui::TableNextRow();
          ImGui::TableNextColumn(); ImGui::TextUnformatted(k.label.empty() ? "--" : k.label.c_str());
          ImGui::TableNextColumn(); ImGui::TextUnformatted(key_type_name(k.type));
          ImGui::TableNextColumn(); ImGui::TextUnformatted(k.target.c_str());
          ImGui::TableNextColumn();
          std::string kh = bytes_to_hex(k.key_bytes);
          if (kh.size() > 14) kh = kh.substr(0, 14) + "...";
          ImGui::TextUnformatted(kh.c_str());
          ImGui::TableNextColumn();
          if (ImGui::SmallButton("Apply")) {
            auto rep = eng.apply_key_to_target(k);
            st.key_status_msg = rep.note;
          }
          ImGui::SameLine();
          if (ImGui::SmallButton("Del")) {
            eng.key_store().remove(k.id);
            eng.key_store().save_file(st.key_file_path);
            st.key_status_msg = "Deleted key";
          }
          ImGui::PopID();
        }
        ImGui::EndTable();
      }
      ImGui::EndTabItem();
    }

    ImGui::EndTabBar();
  }

  ImGui::End();
}

}  // namespace rta::ui
