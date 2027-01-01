#pragma once
#include "app/engine.h"
#include "ui/waterfall_tex.h"
#include <cstdint>
#include <string>

namespace rta::ui {

struct UiState {
  // Source controls
  char sock_path[256]   = "/tmp/mt7927-sdr.sock";
  char replay_path[512] = "capture.wf0";
  int  lo_mhz = 2442;
  float replay_speed = 1.0f;
  bool replay_loop = false;
  float snr_thresh_db = 10.0f;
  std::string status_msg;

  // Selection & M1/M2 measurement markers (in seconds relative to capture start)
  uint64_t selected_id = 0;
  uint64_t m1_id = 0;
  bool     has_m1 = false, has_m2 = false;
  double   m1_sec = 0.0, m2_sec = 0.0;

  // Wireshark Details <-> Hex Inspector synchronized byte highlight
  int hl_pos = -1;
  int hl_size = 0;
  std::string hl_label;

  // Overview pane filters
  int  ov_tab = 0;  // 0=All, 1=BLE, 2=BR/EDR, 3=Adv, 4=Data, 5=Errors
  char filter_text[128] = "";
  int  filter_ch = -1;
  bool filter_crc_only = false;
  bool follow_tail = true;

  // Instant Timing view state (time window in seconds)
  double tm_t0 = 0.0;
  double tm_span = 0.050;  // 50 ms default window
  bool   tm_live_edge = true;
  bool   tm_by_channel = false;

  // Spectrum & Waterfall state
  bool  spec_peak_hold = true;
  float wf_db_min = -100.0f;
  float wf_db_max = -25.0f;
  WaterfallTex waterfall;

  // Manual target inputs (Devices pane)
  char add_aa_hex[32] = "";
  char add_lap_hex[32] = "";

  // Export status
  char export_path[256] = "/tmp/mt7927_capture.pcapng";

  // Docking initialization
  bool layout_initialized = false;
};

// Individual Ellisys views
void draw_overview_window(Engine& eng, UiState& st);
void draw_timing_window(Engine& eng, UiState& st);
void draw_spectrum_window(Engine& eng, UiState& st);
void draw_details_and_hex_windows(Engine& eng, UiState& st);
void draw_phy_window(Engine& eng, UiState& st);
void draw_devices_window(Engine& eng, UiState& st);

// Top-level workstation frame
void render_workstation(Engine& eng, UiState& st);

}  // namespace rta::ui
