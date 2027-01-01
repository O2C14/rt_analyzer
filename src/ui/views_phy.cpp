#include "ui/app_ui.h"
#include "imgui.h"
#include "implot.h"
#include <cmath>
#include <vector>

namespace rta::ui {

void draw_phy_window(Engine& eng, UiState& st) {
  if (!ImGui::Begin("PHY / RF Inspector (Constellation & FM Eye)")) {
    ImGui::End();
    return;
  }

  PacketEntry pe;
  if (st.selected_id == 0 || !eng.store().get_by_id(st.selected_id, pe) || !pe.pkt.diag) {
    ImGui::TextDisabled("Select a BLE or Classic EDR packet to inspect its RF constellation / FM waveform.");
    ImGui::End();
    return;
  }

  const auto& p = pe.pkt;
  const auto& d = *p.diag;

  ImGui::Text("PHY: %s  |  CFO: %+.0f Hz  |  Drift: %+.1f ppm  |  SNR: %.1f dB",
              phy_name(p.phy), p.cfo_hz, p.timing_ppm, p.snr_db);
  if (p.evm_pct > 0.0f) {
    ImGui::SameLine(0, 14);
    ImGui::TextColored(ImVec4(0.95f, 0.78f, 0.25f, 1.0f), "RMS EVM: %.2f%%", p.evm_pct);
  }
  ImGui::Separator();

  ImVec2 avail = ImGui::GetContentRegionAvail();

  // EDR 2M / EDR 3M Differential Constellation
  if (!d.constellation.empty()) {
    std::vector<float> xi, xq;
    xi.reserve(d.constellation.size());
    xq.reserve(d.constellation.size());
    for (const auto& pt : d.constellation) {
      xi.push_back(pt[0]);
      xq.push_back(pt[1]);
    }
    // Ideal 8DPSK / pi/4-DQPSK reference points
    float ref_i[8], ref_q[8];
    int n_ref = (p.phy == Phy::EDR2M) ? 4 : 8;
    for (int k = 0; k < n_ref; ++k) {
      float ang = (p.phy == Phy::EDR2M) ? float(k * 2 + 1) * float(M_PI / 4.0)
                                        : float(k) * float(M_PI / 4.0);
      ref_i[k] = std::cos(ang);
      ref_q[k] = std::sin(ang);
    }

    if (ImPlot::BeginPlot("##EdrConst", ImVec2(-1, std::max(150.0f, avail.y)), ImPlotFlags_Equal)) {
      ImPlot::SetupAxes("In-Phase (I)", "Quadrature (Q)");
      ImPlot::SetupAxisLimits(ImAxis_X1, -1.45, 1.45, ImGuiCond_Always);
      ImPlot::SetupAxisLimits(ImAxis_Y1, -1.45, 1.45, ImGuiCond_Always);

      {
        ImPlotSpec sp;
        sp.Marker = ImPlotMarker_Cross;
        sp.MarkerSize = 7.0f;
        sp.LineColor = ImVec4(1.0f, 0.85f, 0.25f, 0.9f);
        sp.LineWeight = 1.5f;
        ImPlot::PlotScatter("Ideal", ref_i, ref_q, n_ref, sp);
      }
      {
        ImPlotSpec sp;
        sp.Marker = ImPlotMarker_Circle;
        sp.MarkerSize = 2.5f;
        sp.LineColor = ImVec4(0.22f, 0.84f, 0.96f, 0.85f);
        ImPlot::PlotScatter("Symbols", xi.data(), xq.data(), int(xi.size()), sp);
      }
      ImPlot::EndPlot();
    }
  } else if (!d.fm.empty()) {
    // GFSK Instantaneous Frequency (FM) + Magnitude Envelope
    int n = int(std::min<size_t>(d.fm.size(), 2048));
    std::vector<float> t_us(static_cast<size_t>(n)), fm_khz(static_cast<size_t>(n));
    for (int i = 0; i < n; ++i) {
      t_us[size_t(i)]   = float(i) * 1e6f / d.fs_hz;
      fm_khz[size_t(i)] = d.fm[size_t(i)] * 1e-3f;
    }

    float h1 = std::max(100.0f, avail.y * 0.62f);
    float h2 = std::max(70.0f, avail.y - h1 - 6.0f);

    if (ImPlot::BeginPlot("##GfskFm", ImVec2(-1, h1), ImPlotFlags_NoMenus)) {
      ImPlot::SetupAxes("Time (us)", "Inst Freq (kHz)");
      ImPlot::SetupAxisLimits(ImAxis_Y1, -800.0, 800.0, ImGuiCond_Once);
      ImPlotSpec sp; sp.LineColor = ImVec4(0.20f, 0.86f, 0.66f, 1.0f); sp.LineWeight = 1.3f;
      ImPlot::PlotLine("FM (kHz)", t_us.data(), fm_khz.data(), n, sp);
      ImPlot::EndPlot();
    }
    if (!d.mag.empty() && ImPlot::BeginPlot("##GfskMag", ImVec2(-1, h2), ImPlotFlags_NoMenus)) {
      ImPlot::SetupAxes("Time (us)", "Envelope");
      ImPlotSpec sp; sp.LineColor = ImVec4(0.95f, 0.72f, 0.25f, 1.0f); sp.LineWeight = 1.3f;
      ImPlot::PlotLine("Mag", t_us.data(), d.mag.data(), n, sp);
      ImPlot::EndPlot();
    }
  } else {
    ImGui::TextDisabled("No PHY trace attached to this packet.");
  }

  ImGui::End();
}

}  // namespace rta::ui
