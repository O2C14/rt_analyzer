#pragma once
#include "app/engine.h"
#include "ui/waterfall_tex.h"
#include <cstdio>
#include <cstdint>
#include <string>
#include <vector>

namespace rta::ui {

enum class TimeUnit : uint8_t { Sec = 0, Ms = 1, Us = 2, Ns = 3 };

inline const char* time_unit_label(TimeUnit u) {
  switch (u) {
    case TimeUnit::Sec: return "s";
    case TimeUnit::Ms:  return "ms";
    case TimeUnit::Us:  return "us";
    case TimeUnit::Ns:  return "ns";
    default:            return "ms";
  }
}

inline std::string format_time(double sec, TimeUnit u) {
  char buf[64];
  switch (u) {
    case TimeUnit::Sec: std::snprintf(buf, sizeof(buf), "%.6f s", sec); break;
    case TimeUnit::Ms:  std::snprintf(buf, sizeof(buf), "%.3f ms", sec * 1e3); break;
    case TimeUnit::Us:  std::snprintf(buf, sizeof(buf), "%.1f us", sec * 1e6); break;
    case TimeUnit::Ns:  std::snprintf(buf, sizeof(buf), "%.0f ns", sec * 1e9); break;
  }
  return buf;
}

inline std::string format_delta_time(double dt_sec, TimeUnit u) {
  char buf[64];
  switch (u) {
    case TimeUnit::Sec: std::snprintf(buf, sizeof(buf), "%.6f s", dt_sec); break;
    case TimeUnit::Ms:  std::snprintf(buf, sizeof(buf), "%.3f ms", dt_sec * 1e3); break;
    case TimeUnit::Us:  std::snprintf(buf, sizeof(buf), "%.2f us", dt_sec * 1e6); break;
    case TimeUnit::Ns:  std::snprintf(buf, sizeof(buf), "%.0f ns", dt_sec * 1e9); break;
  }
  return buf;
}

struct TimeAnchor {
  uint32_t id = 0;
  double   t_sec = 0.0;
  bool     snapped = false;
  uint64_t snap_pkt_id = 0;
  bool     snap_is_end = false;
};

struct UiState {
  // Source controls
  char sock_path[256]   = "/tmp/mt7927-sdr.sock";
  char replay_path[512] = "capture.wf0";
  int  lo_mhz = 2442;
  int  live_msps = 80;
  float replay_speed = 1.0f;
  bool replay_loop = false;
  float snr_thresh_db = 10.0f;
  std::string status_msg = "Idle (click LIVE MT7927 or Replay .wf0 to start)";

  // Selection & M1/M2 measurement markers (in seconds relative to capture start)
  uint64_t selected_id = 0;
  bool     scroll_to_selected = false;
  uint64_t m1_id = 0;
  bool     has_m1 = false, has_m2 = false;
  double   m1_sec = 0.0, m2_sec = 0.0;

  // Wireshark Details <-> Hex Inspector synchronized byte highlight
  int hl_pos = -1;
  int hl_size = 0;
  std::string hl_label;

  // Global display filters & units
  bool     filter_crc_only = false;   // Global CRC OK filter (Overview + Timing + RF Timing)
  bool     show_mhdt = false;         // Global mHDT display toggle (default OFF; still captured)
  bool     show_qhs = false;          // Global QHS display toggle (default OFF; still captured)
  TimeUnit time_unit = TimeUnit::Ms;  // Global time unit (s / ms / us / ns)

  // Overview pane filters
  int  ov_tab = 0;  // 0=All, 1=BLE, 2=BR/EDR, 3=Adv, 4=Data, 5=Errors
  char filter_text[128] = "";
  int  filter_ch = -1;
  bool follow_tail = true;

  // Instant Timing & RF Channel Timing shared time window (in seconds)
  double tm_t0 = 0.0;
  double tm_span = 0.050;  // 50 ms default window
  bool   tm_live_edge = true;
  bool   tm_by_channel = false;

  // RF Channel Timing View & Multi-Anchor state
  bool rf_active_only = true;
  bool snap_edges = true;
  bool add_anchor_mode = false;
  int  dragging_anchor_idx = -1;
  std::vector<TimeAnchor> anchors;
  uint32_t next_anchor_id = 1;

  // Spectrum & Waterfall state
  bool  spec_peak_hold = true;
  float wf_db_min = -100.0f;
  float wf_db_max = -25.0f;
  WaterfallTex waterfall;

  // Manual target inputs (Devices pane)
  char add_aa_hex[32] = "";
  char add_lap_hex[32] = "";

  // Key Manager inputs (Devices -> Keys & Decryption tab)
  int  key_type_idx = 0;
  char key_target[64] = "*";
  char key_hex[128] = "";
  char key_iv_hex[64] = "";
  char key_bdaddr_hex[32] = "";
  char key_label[64] = "";
  char key_file_path[256] = "";
  std::string key_status_msg;

  // Export status
  char export_path[256] = "/tmp/mt7927_capture.pcapng";

  // Docking initialization
  bool layout_initialized = false;
};

// Global visibility rule shared by Protocol Overview, Instant Timing, and RF Channel Timing.
inline bool packet_visible_global(const Packet& p, const UiState& st) {
  if (st.filter_crc_only && !p.crc_ok) return false;
  if (!st.show_mhdt && phy_is_mhdt(p.phy)) return false;
  if (!st.show_qhs && phy_is_qhs(p.phy)) return false;
  return true;
}

// Individual Ellisys views
void draw_overview_window(Engine& eng, UiState& st);
void draw_timing_window(Engine& eng, UiState& st);
void draw_rf_timing_window(Engine& eng, UiState& st);
void draw_spectrum_window(Engine& eng, UiState& st);
void draw_details_and_hex_windows(Engine& eng, UiState& st);
void draw_phy_window(Engine& eng, UiState& st);
void draw_devices_window(Engine& eng, UiState& st);

// Top-level workstation frame
void render_workstation(Engine& eng, UiState& st);

}  // namespace rta::ui
