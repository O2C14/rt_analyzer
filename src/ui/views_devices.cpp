#include "ui/app_ui.h"
#include "imgui.h"
#include "implot.h"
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

  if (ImGui::BeginTabBar("DevTabs")) {
    // Tab 1: Active BLE Connections & Classic Piconets
    if (ImGui::BeginTabItem("Active Links")) {
      ImGui::SetNextItemWidth(130);
      ImGui::InputTextWithHint("##addaa", "BLE AA[:CRCInit]", st.add_aa_hex, sizeof(st.add_aa_hex));
      ImGui::SameLine();
      if (ImGui::SmallButton("Add AA") && st.add_aa_hex[0]) {
        std::string s = st.add_aa_hex;
        auto colon = s.find(':');
        uint32_t aa = uint32_t(std::strtoul(s.substr(0, colon).c_str(), nullptr, 16));
        int64_t ci = (colon != std::string::npos) ? int64_t(std::strtoul(s.substr(colon + 1).c_str(), nullptr, 16)) : -1;
        if (aa != 0) eng.add_le_aa(aa, ci);
        st.add_aa_hex[0] = '\0';
      }
      ImGui::SameLine(0, 12);
      ImGui::SetNextItemWidth(110);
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
      if (ImGui::BeginTable("LinksTbl", 5, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY)) {
        ImGui::TableSetupColumn("Link");
        ImGui::TableSetupColumn("PHY", ImGuiTableColumnFlags_WidthFixed, 60);
        ImGui::TableSetupColumn("Pkts", ImGuiTableColumnFlags_WidthFixed, 56);
        ImGui::TableSetupColumn("OK%", ImGuiTableColumnFlags_WidthFixed, 52);
        ImGui::TableSetupColumn("Endpoints / Info");
        ImGui::TableHeadersRow();
        for (const auto& l : links) {
          ImGui::TableNextRow();
          ImGui::TableNextColumn(); ImGui::TextUnformatted(l.name.c_str());
          ImGui::TableNextColumn(); ImGui::TextUnformatted(l.phy.c_str());
          ImGui::TableNextColumn(); ImGui::Text("%llu", (unsigned long long)l.pkts);
          ImGui::TableNextColumn();
          double pct = l.pkts ? (100.0 * double(l.pkts_ok) / double(l.pkts)) : 0.0;
          ImGui::Text("%.1f%%", pct);
          ImGui::TableNextColumn();
          if (!l.central.empty()) ImGui::Text("%s -> %s", l.central.c_str(), l.peripheral.c_str());
          else if (l.kind == PktKind::LE) ImGui::Text("CRCInit=0x%06X", l.crc_init);
          else ImGui::Text("LAP=0x%06X", l.lap);
        }
        ImGui::EndTable();
      }
      ImGui::EndTabItem();
    }

    // Tab 2: Discovered Devices
    if (ImGui::BeginTabItem("Devices")) {
      auto devs = eng.devices();
      if (ImGui::BeginTable("DevsTbl", 5, ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY)) {
        ImGui::TableSetupColumn("Address", ImGuiTableColumnFlags_WidthFixed, 130);
        ImGui::TableSetupColumn("Type", ImGuiTableColumnFlags_WidthFixed, 54);
        ImGui::TableSetupColumn("Name");
        ImGui::TableSetupColumn("RSSI", ImGuiTableColumnFlags_WidthFixed, 54);
        ImGui::TableSetupColumn("Pkts", ImGuiTableColumnFlags_WidthFixed, 54);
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

    ImGui::EndTabBar();
  }

  ImGui::End();
}

}  // namespace rta::ui
