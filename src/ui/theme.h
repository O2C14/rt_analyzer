#pragma once
#include "core/types.h"
#include "imgui.h"
#include <cstdint>

namespace rta::ui {

void apply_ellisys_theme();

ImU32 phy_color_u32(Phy p);
ImVec4 phy_color_v4(Phy p);
ImU32 status_color_u32(PktStatus st);
ImU32 row_tint_u32(const Packet& p, bool is_m1);

// Draw a compact colored PHY badge inside a table cell or toolbar
void draw_phy_pill(Phy p);

// Modulate packet icon color brightness by RSSI (-95..-25 dBm -> 0.30..1.00).
ImU32 rssi_scaled_color(ImU32 base_col, float rssi_dbm);

}  // namespace rta::ui
