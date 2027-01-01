#include "ui/app_ui.h"
#include "imgui.h"
#include "implot.h"
#include <algorithm>
#include <cstdio>
#include <vector>

namespace rta::ui {

void draw_spectrum_window(Engine& eng, UiState& st) {
  if (!ImGui::Begin("2.4 GHz Spectrum & Waterfall")) {
    ImGui::End();
    return;
  }

  ImGui::Checkbox("Peak Hold", &st.spec_peak_hold);
  ImGui::SameLine();
  if (ImGui::SmallButton("Reset Hold")) eng.store().reset_peak_hold();
  ImGui::SameLine(0, 12);
  ImGui::SetNextItemWidth(90);
  if (ImGui::SliderFloat("SNR Thr (dB)", &st.snr_thresh_db, 5.0f, 25.0f, "%.1f")) {
    eng.set_threshold_db(st.snr_thresh_db);
  }
  ImGui::SameLine(0, 10);
  ImGui::SetNextItemWidth(70);
  ImGui::DragFloat("Min dB", &st.wf_db_min, 1.0f, -120.0f, -40.0f, "%.0f");
  ImGui::SameLine();
  ImGui::SetNextItemWidth(70);
  ImGui::DragFloat("Max dB", &st.wf_db_max, 1.0f, -60.0f, 0.0f, "%.0f");

  std::vector<SpectrumRow> rows;
  eng.store().copy_spectrum(rows, 256);
  st.waterfall.update_from_rows(rows, st.wf_db_min, st.wf_db_max);

  ImVec2 avail = ImGui::GetContentRegionAvail();
  float top_h = std::max(100.0f, avail.y * 0.52f);
  float bot_h = std::max(80.0f, avail.y - top_h - 6.0f);

  // Top half: ImPlot live spectrum + peak hold
  if (!rows.empty()) {
    const auto& cur = rows.back();
    int n = cur.nbins;
    int half = n / 2;
    float xs[64], ys_avg[64], ys_pk[64], ys_hold[64];
    std::array<float, 96> hold_db{};
    int h_nb = n, h_lo = cur.lo_mhz;
    eng.store().copy_peak_hold(hold_db, h_nb, h_lo);

    for (int i = 0; i < n && i < 64; ++i) {
      xs[i] = float(cur.lo_mhz + (i - half));
      ys_avg[i] = cur.pwr_db[size_t(i)];
      ys_pk[i]  = cur.peak_db[size_t(i)];
      ys_hold[i] = hold_db[size_t(i)];
    }

    if (ImPlot::BeginPlot("##SpecPlot", ImVec2(-1, top_h), ImPlotFlags_NoTitle | ImPlotFlags_NoMenus)) {
      ImPlot::SetupAxes("Freq (MHz) [40 MHz CBW160 folded 80 MHz]", "dBFS");
      ImPlot::SetupAxisLimits(ImAxis_X1, double(xs[0]), double(xs[n - 1]), ImGuiCond_Always);
      ImPlot::SetupAxisLimits(ImAxis_Y1, double(st.wf_db_min), double(st.wf_db_max), ImGuiCond_Always);

      if (st.spec_peak_hold) {
        ImPlotSpec sp; sp.LineColor = ImVec4(0.95f, 0.45f, 0.22f, 0.85f); sp.LineWeight = 1.4f;
        ImPlot::PlotLine("Peak Hold", xs, ys_hold, n, sp);
      }
      {
        ImPlotSpec sp; sp.LineColor = ImVec4(0.95f, 0.82f, 0.24f, 0.90f); sp.LineWeight = 1.3f;
        ImPlot::PlotLine("Peak", xs, ys_pk, n, sp);
      }
      {
        ImPlotSpec sp; sp.FillColor = ImVec4(0.18f, 0.72f, 0.92f, 0.25f);
        ImPlot::PlotShaded("Avg", xs, ys_avg, n, double(st.wf_db_min), sp);
      }
      {
        ImPlotSpec sp; sp.LineColor = ImVec4(0.22f, 0.82f, 0.96f, 1.0f); sp.LineWeight = 1.8f;
        ImPlot::PlotLine("Avg", xs, ys_avg, n, sp);
      }
      ImPlot::EndPlot();
    }
  } else {
    ImGui::BeginChild("SpecEmpty", ImVec2(-1, top_h), true);
    ImGui::TextDisabled("Waiting for 40 MSps IQ spectrum stream...");
    ImGui::EndChild();
  }

  // Bottom half: Rolling OpenGL Waterfall Heatmap
  if (st.waterfall.tex_id() != 0) {
    ImVec2 p0 = ImGui::GetCursorScreenPos();
    ImGui::Image((ImTextureID)(intptr_t)st.waterfall.tex_id(), ImVec2(avail.x, bot_h));
    if (ImGui::IsItemHovered() && !rows.empty()) {
      float mx = ImGui::GetIO().MousePos.x;
      float frac = std::max(0.0f, std::min(0.999f, (mx - p0.x) / std::max(1.0f, avail.x)));
      const auto& cur = rows.back();
      int bin = int(frac * cur.nbins);
      int freq = cur.lo_mhz + (bin - cur.nbins / 2);
      int ch = freq - 2402;
      ImGui::SetTooltip("%d MHz (RF Ch %d) | Avg %.1f dBFS | Peak %.1f dBFS",
                        freq, ch, cur.pwr_db[size_t(bin)], cur.peak_db[size_t(bin)]);
    }
  }

  ImGui::End();
}

}  // namespace rta::ui
