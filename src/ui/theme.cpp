#include "ui/theme.h"

namespace rta::ui {

void apply_ellisys_theme() {
  ImGui::StyleColorsDark();
  ImGuiStyle& s = ImGui::GetStyle();
  s.WindowRounding = 3.0f;
  s.FrameRounding = 3.0f;
  s.TabRounding = 3.0f;
  s.GrabRounding = 2.0f;
  s.ScrollbarRounding = 3.0f;
  s.WindowPadding = ImVec2(6.0f, 6.0f);
  s.FramePadding = ImVec2(6.0f, 3.0f);
  s.ItemSpacing = ImVec2(6.0f, 4.0f);
  s.CellPadding = ImVec2(5.0f, 2.0f);
  s.WindowBorderSize = 1.0f;
  s.FrameBorderSize = 1.0f;

  ImVec4* c = s.Colors;
  c[ImGuiCol_WindowBg]            = ImVec4(0.082f, 0.098f, 0.125f, 1.00f);
  c[ImGuiCol_ChildBg]             = ImVec4(0.070f, 0.086f, 0.112f, 1.00f);
  c[ImGuiCol_PopupBg]             = ImVec4(0.095f, 0.115f, 0.148f, 0.98f);
  c[ImGuiCol_Border]              = ImVec4(0.200f, 0.245f, 0.315f, 0.85f);
  c[ImGuiCol_FrameBg]             = ImVec4(0.120f, 0.145f, 0.188f, 1.00f);
  c[ImGuiCol_FrameBgHovered]      = ImVec4(0.165f, 0.205f, 0.268f, 1.00f);
  c[ImGuiCol_FrameBgActive]       = ImVec4(0.200f, 0.260f, 0.345f, 1.00f);
  c[ImGuiCol_TitleBg]             = ImVec4(0.065f, 0.080f, 0.105f, 1.00f);
  c[ImGuiCol_TitleBgActive]       = ImVec4(0.095f, 0.125f, 0.175f, 1.00f);
  c[ImGuiCol_MenuBarBg]           = ImVec4(0.060f, 0.075f, 0.100f, 1.00f);
  c[ImGuiCol_Header]              = ImVec4(0.160f, 0.285f, 0.440f, 0.65f);
  c[ImGuiCol_HeaderHovered]       = ImVec4(0.200f, 0.355f, 0.545f, 0.80f);
  c[ImGuiCol_HeaderActive]        = ImVec4(0.235f, 0.420f, 0.640f, 0.95f);
  c[ImGuiCol_Tab]                 = ImVec4(0.100f, 0.125f, 0.165f, 1.00f);
  c[ImGuiCol_TabHovered]          = ImVec4(0.190f, 0.340f, 0.520f, 1.00f);
  c[ImGuiCol_TabSelected]         = ImVec4(0.165f, 0.300f, 0.470f, 1.00f);
  c[ImGuiCol_TableHeaderBg]       = ImVec4(0.110f, 0.135f, 0.178f, 1.00f);
  c[ImGuiCol_TableBorderStrong]   = ImVec4(0.200f, 0.245f, 0.320f, 0.90f);
  c[ImGuiCol_TableBorderLight]    = ImVec4(0.150f, 0.180f, 0.230f, 0.50f);
  c[ImGuiCol_TableRowBg]          = ImVec4(0.075f, 0.090f, 0.118f, 1.00f);
  c[ImGuiCol_TableRowBgAlt]       = ImVec4(0.090f, 0.108f, 0.138f, 1.00f);
  c[ImGuiCol_Button]              = ImVec4(0.145f, 0.185f, 0.245f, 1.00f);
  c[ImGuiCol_ButtonHovered]       = ImVec4(0.205f, 0.285f, 0.400f, 1.00f);
  c[ImGuiCol_ButtonActive]        = ImVec4(0.240f, 0.360f, 0.520f, 1.00f);
  c[ImGuiCol_Text]                = ImVec4(0.905f, 0.925f, 0.955f, 1.00f);
  c[ImGuiCol_TextDisabled]        = ImVec4(0.500f, 0.550f, 0.625f, 1.00f);
  c[ImGuiCol_DockingPreview]      = ImVec4(0.240f, 0.560f, 0.880f, 0.70f);
}

ImVec4 phy_color_v4(Phy p) {
  switch (p) {
    case Phy::LE1M:      return ImVec4(0.18f, 0.78f, 0.88f, 1.0f);  // cyan
    case Phy::LE2M:      return ImVec4(0.16f, 0.84f, 0.62f, 1.0f);  // emerald/teal
    case Phy::LECodedS2:
    case Phy::LECodedS8: return ImVec4(0.52f, 0.72f, 0.96f, 1.0f);
    case Phy::BR1M:      return ImVec4(0.36f, 0.58f, 0.96f, 1.0f);  // royal blue
    case Phy::EDR2M:     return ImVec4(0.95f, 0.74f, 0.22f, 1.0f);  // amber
    case Phy::EDR3M:     return ImVec4(0.96f, 0.46f, 0.22f, 1.0f);  // orange
    case Phy::MHDT4M:    return ImVec4(0.76f, 0.42f, 0.96f, 1.0f);  // lavender
    case Phy::MHDT6M:    return ImVec4(0.86f, 0.34f, 0.88f, 1.0f);  // orchid
    case Phy::MHDT8M:    return ImVec4(0.96f, 0.26f, 0.72f, 1.0f);  // magenta
    default:             return ImVec4(0.60f, 0.65f, 0.72f, 1.0f);
  }
}

ImU32 phy_color_u32(Phy p) {
  return ImGui::ColorConvertFloat4ToU32(phy_color_v4(p));
}

ImU32 status_color_u32(PktStatus st) {
  switch (st) {
    case PktStatus::Ok:       return IM_COL32(72, 214, 126, 255);
    case PktStatus::CrcError: return IM_COL32(242, 86, 86, 255);
    case PktStatus::HecError: return IM_COL32(240, 178, 64, 255);
    default:                  return IM_COL32(150, 165, 185, 255);
  }
}

ImU32 row_tint_u32(const Packet& p, bool is_m1) {
  if (is_m1) return IM_COL32(190, 150, 30, 55);
  if (p.status == PktStatus::CrcError) return IM_COL32(180, 36, 36, 42);
  if (p.kind == PktKind::LE) {
    if (p.aa == uint32_t(kBleAdvAA)) return IM_COL32(24, 115, 76, 30);
    return IM_COL32(20, 88, 122, 26);
  }
  if (phy_is_mhdt(p.phy)) return IM_COL32(145, 32, 108, 38);
  if (p.phy == Phy::EDR3M) return IM_COL32(140, 62, 18, 34);
  if (p.phy == Phy::EDR2M) return IM_COL32(128, 96, 18, 30);
  return IM_COL32(34, 62, 120, 26);
}

void draw_phy_pill(Phy p) {
  ImVec4 col = phy_color_v4(p);
  ImVec2 pos = ImGui::GetCursorScreenPos();
  const char* txt = phy_name(p);
  ImVec2 ts = ImGui::CalcTextSize(txt);
  ImVec2 pad(4.0f, 1.0f);
  ImDrawList* dl = ImGui::GetWindowDrawList();
  ImU32 bg = ImGui::ColorConvertFloat4ToU32(ImVec4(col.x, col.y, col.z, 0.22f));
  ImU32 bd = ImGui::ColorConvertFloat4ToU32(ImVec4(col.x, col.y, col.z, 0.65f));
  ImU32 fg = ImGui::ColorConvertFloat4ToU32(col);
  dl->AddRectFilled(pos, ImVec2(pos.x + ts.x + pad.x * 2, pos.y + ts.y + pad.y * 2), bg, 3.0f);
  dl->AddRect(pos, ImVec2(pos.x + ts.x + pad.x * 2, pos.y + ts.y + pad.y * 2), bd, 3.0f);
  dl->AddText(ImVec2(pos.x + pad.x, pos.y + pad.y), fg, txt);
  ImGui::Dummy(ImVec2(ts.x + pad.x * 2, ts.y + pad.y * 2));
}

ImU32 rssi_scaled_color(ImU32 base_col, float rssi_dbm) {
  float t = (rssi_dbm - (-95.0f)) / (-25.0f - (-95.0f));
  if (t < 0.0f) t = 0.0f;
  if (t > 1.0f) t = 1.0f;
  float k = 0.30f + 0.70f * t;
  uint32_t r = uint32_t(((base_col >> IM_COL32_R_SHIFT) & 0xFFu) * k);
  uint32_t g = uint32_t(((base_col >> IM_COL32_G_SHIFT) & 0xFFu) * k);
  uint32_t b = uint32_t(((base_col >> IM_COL32_B_SHIFT) & 0xFFu) * k);
  uint32_t a = (base_col >> IM_COL32_A_SHIFT) & 0xFFu;
  return IM_COL32(r > 255 ? 255 : r, g > 255 ? 255 : g, b > 255 ? 255 : b, a);
}

}  // namespace rta::ui
