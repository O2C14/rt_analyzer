#include "app/engine.h"
#include "ui/app_ui.h"
#include "ui/theme.h"

#include "imgui.h"
#include "imgui_impl_opengl3.h"
#include "imgui_impl_sdl2.h"
#include "implot.h"

#include <GL/gl.h>
#include <SDL.h>
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace {

bool save_gl_screenshot_ppm(const std::string& path, int w, int h) {
  std::vector<uint8_t> rgb(static_cast<size_t>(w) * static_cast<size_t>(h) * 3u);
  glPixelStorei(GL_PACK_ALIGNMENT, 1);
  glReadPixels(0, 0, w, h, GL_RGB, GL_UNSIGNED_BYTE, rgb.data());
  FILE* fp = std::fopen(path.c_str(), "wb");
  if (!fp) return false;
  std::fprintf(fp, "P6\n%d %d\n255\n", w, h);
  for (int y = h - 1; y >= 0; --y) {
    std::fwrite(rgb.data() + static_cast<size_t>(y) * static_cast<size_t>(w) * 3u,
                1, static_cast<size_t>(w) * 3u, fp);
  }
  std::fclose(fp);
  return true;
}

}  // namespace

int main(int argc, char** argv) {
  std::string replay_path;
  std::string screenshot_path;
  bool want_live = false;
  bool auto_start = false;
  bool show_mhdt = false;
  bool show_qhs = false;
  std::vector<std::string> tlv_paths;
  double speed = 1.0;
  double quit_after = 0.0;
  int lo_mhz = 2442;
  int msps = 80;
  int win_w = 1600, win_h = 960;

  for (int i = 1; i < argc; ++i) {
    std::string a = argv[i];
    if (a == "--replay" && i + 1 < argc) replay_path = argv[++i];
    else if (a == "--live") want_live = true;
    else if (a == "--auto-start") auto_start = true;
    else if (a == "--show-mhdt") show_mhdt = true;
    else if (a == "--show-qhs") show_qhs = true;
    else if (a == "--tlv" && i + 1 < argc) tlv_paths.push_back(argv[++i]);
    else if (a == "--speed" && i + 1 < argc) speed = std::atof(argv[++i]);
    else if (a == "--lo" && i + 1 < argc) lo_mhz = std::atoi(argv[++i]);
    else if (a == "--msps" && i + 1 < argc) msps = std::atoi(argv[++i]);
    else if (a == "--screenshot" && i + 1 < argc) screenshot_path = argv[++i];
    else if (a == "--quit-after" && i + 1 < argc) quit_after = std::atof(argv[++i]);
    else if (a == "--width" && i + 1 < argc) win_w = std::atoi(argv[++i]);
    else if (a == "--height" && i + 1 < argc) win_h = std::atoi(argv[++i]);
  }

  if (SDL_Init(SDL_INIT_VIDEO | SDL_INIT_TIMER) != 0) {
    std::fprintf(stderr, "SDL_Init failed: %s\n", SDL_GetError());
    return 1;
  }

  const char* glsl_version = "#version 130";
  SDL_GL_SetAttribute(SDL_GL_CONTEXT_FLAGS, 0);
  SDL_GL_SetAttribute(SDL_GL_CONTEXT_PROFILE_MASK, SDL_GL_CONTEXT_PROFILE_CORE);
  SDL_GL_SetAttribute(SDL_GL_CONTEXT_MAJOR_VERSION, 3);
  SDL_GL_SetAttribute(SDL_GL_CONTEXT_MINOR_VERSION, 3);
  SDL_GL_SetAttribute(SDL_GL_DOUBLEBUFFER, 1);

  SDL_Window* win = SDL_CreateWindow(
      "MT7927 Real-Time Dual-Mode Bluetooth Analyzer (Ellisys-Style + Wireshark)",
      SDL_WINDOWPOS_CENTERED, SDL_WINDOWPOS_CENTERED, win_w, win_h,
      SDL_WINDOW_OPENGL | SDL_WINDOW_RESIZABLE | SDL_WINDOW_ALLOW_HIGHDPI);
  if (!win) {
    std::fprintf(stderr, "SDL_CreateWindow failed: %s\n", SDL_GetError());
    SDL_Quit();
    return 1;
  }

  SDL_GLContext gl_ctx = SDL_GL_CreateContext(win);
  if (!gl_ctx) {
    SDL_GL_SetAttribute(SDL_GL_CONTEXT_PROFILE_MASK, 0);
    SDL_GL_SetAttribute(SDL_GL_CONTEXT_MAJOR_VERSION, 3);
    SDL_GL_SetAttribute(SDL_GL_CONTEXT_MINOR_VERSION, 0);
    gl_ctx = SDL_GL_CreateContext(win);
  }
  if (!gl_ctx) {
    std::fprintf(stderr, "SDL_GL_CreateContext failed: %s\n", SDL_GetError());
    SDL_DestroyWindow(win);
    SDL_Quit();
    return 1;
  }
  SDL_GL_MakeCurrent(win, gl_ctx);
  SDL_GL_SetSwapInterval(1);

  IMGUI_CHECKVERSION();
  ImGui::CreateContext();
  ImPlot::CreateContext();
  ImGuiIO& io = ImGui::GetIO();
  io.ConfigFlags |= ImGuiConfigFlags_DockingEnable;
  io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;
  if (!screenshot_path.empty()) io.IniFilename = nullptr;

  rta::ui::apply_ellisys_theme();
  ImGui_ImplSDL2_InitForOpenGL(win, gl_ctx);
  ImGui_ImplOpenGL3_Init(glsl_version);

  rta::EngineConfig ecfg;
  rta::Engine eng(ecfg);
  rta::ui::UiState st;
  st.lo_mhz = lo_mhz;
  st.live_msps = msps;
  st.replay_speed = float(speed);
  st.show_mhdt = show_mhdt;
  st.show_qhs = show_qhs;
  for (const auto& tp : tlv_paths) eng.key_store().import_btstack_tlv(tp);
  std::snprintf(st.key_file_path, sizeof(st.key_file_path), "%s", eng.key_store().last_path().c_str());

  if (!replay_path.empty()) {
    std::snprintf(st.replay_path, sizeof(st.replay_path), "%s", replay_path.c_str());
  }

  // Only start capture automatically if --auto-start is explicitly passed!
  std::string err;
  if (auto_start) {
    if (!replay_path.empty()) {
      if (!eng.start_replay(replay_path, speed, false, &err)) st.status_msg = "Replay error: " + err;
      else st.status_msg = "Replaying " + replay_path;
    } else if (want_live) {
      if (!eng.start_live(st.sock_path, st.lo_mhz, st.live_msps, &err)) st.status_msg = "Live error: " + err;
      else st.status_msg = "Streaming live 40 MSps from MT7927";
    }
  }

  auto t_start = std::chrono::steady_clock::now();
  bool done = false;
  bool auto_selected = false;
  bool took_shot = false;

  while (!done) {
    SDL_Event ev;
    while (SDL_PollEvent(&ev)) {
      ImGui_ImplSDL2_ProcessEvent(&ev);
      if (ev.type == SDL_QUIT) done = true;
      if (ev.type == SDL_WINDOWEVENT && ev.window.event == SDL_WINDOWEVENT_CLOSE &&
          ev.window.windowID == SDL_GetWindowID(win)) {
        done = true;
      }
    }

    // For automated screenshot verification: pick a rich packet & seed 2 snapped anchors
    if (!screenshot_path.empty() && auto_start && !auto_selected && eng.store().count() > 40) {
      eng.store().with_read_lock([&](const std::vector<rta::PacketEntry>& pkts) {
        for (size_t i = 0; i < pkts.size(); ++i) {
          const auto& e = pkts[i];
          if (!rta::ui::packet_visible_global(e.pkt, st)) continue;
          if (e.pkt.crc_ok &&
              (rta::phy_is_mhdt(e.pkt.phy) || rta::phy_is_qhs(e.pkt.phy) ||
               (e.has_ws && (e.pkt.phy == rta::Phy::EDR3M || e.ws.protocol == "ATT" ||
                             e.ws.protocol == "RFCOMM" || e.ws.protocol == "BTL2CAP")))) {
            st.selected_id = e.pkt.id;
            st.scroll_to_selected = true;
            st.follow_tail = false;
            st.m1_id = e.pkt.id;
            st.has_m1 = true;
            st.m1_sec = rta::samples_to_us(e.pkt.t_start, eng.store().fs_hz()) * 1e-6;
            st.tm_live_edge = false;
            st.tm_t0 = std::max(0.0, st.m1_sec - 0.008);
            st.tm_span = 0.024;
            if (st.anchors.empty()) {
              rta::ui::TimeAnchor a1;
              a1.id = st.next_anchor_id++;
              a1.t_sec = rta::samples_to_us(e.pkt.t_start, eng.store().fs_hz()) * 1e-6;
              a1.snapped = true;
              a1.snap_pkt_id = e.pkt.id;
              a1.snap_is_end = false;
              st.anchors.push_back(a1);
              // Second anchor snapped to a nearby later packet
              for (size_t j = i + 1; j < pkts.size(); ++j) {
                if (!rta::ui::packet_visible_global(pkts[j].pkt, st)) continue;
                double t2 = rta::samples_to_us(pkts[j].pkt.t_start, eng.store().fs_hz()) * 1e-6;
                if (t2 > a1.t_sec + 0.002) {
                  rta::ui::TimeAnchor a2;
                  a2.id = st.next_anchor_id++;
                  a2.t_sec = t2;
                  a2.snapped = true;
                  a2.snap_pkt_id = pkts[j].pkt.id;
                  a2.snap_is_end = false;
                  st.anchors.push_back(a2);
                  break;
                }
              }
            }
            auto_selected = true;
            break;
          }
        }
      });
    }

    ImGui_ImplOpenGL3_NewFrame();
    ImGui_ImplSDL2_NewFrame();
    ImGui::NewFrame();

    rta::ui::render_workstation(eng, st);

    ImGui::Render();
    int dw = 0, dh = 0;
    SDL_GL_GetDrawableSize(win, &dw, &dh);
    glViewport(0, 0, dw, dh);
    glClearColor(0.06f, 0.075f, 0.10f, 1.0f);
    glClear(GL_COLOR_BUFFER_BIT);
    ImGui_ImplOpenGL3_RenderDrawData(ImGui::GetDrawData());

    double elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - t_start).count();
    if (!screenshot_path.empty() && !took_shot && quit_after > 0.0 && elapsed >= quit_after - 0.25) {
      glFinish();
      save_gl_screenshot_ppm(screenshot_path, dw, dh);
      took_shot = true;
    }

    SDL_GL_SwapWindow(win);

    if (quit_after > 0.0 && elapsed >= quit_after) done = true;
  }

  eng.stop();
  st.waterfall.destroy();
  ImGui_ImplOpenGL3_Shutdown();
  ImGui_ImplSDL2_Shutdown();
  ImPlot::DestroyContext();
  ImGui::DestroyContext();
  SDL_GL_DeleteContext(gl_ctx);
  SDL_DestroyWindow(win);
  SDL_Quit();
  return 0;
}
