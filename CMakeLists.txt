cmake_minimum_required(VERSION 3.16)
project(rt_analyzer LANGUAGES CXX C)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

add_compile_options(-Wall -Wextra -Wno-unused-parameter -fno-stack-protector)

find_package(Threads REQUIRED)
find_package(PkgConfig REQUIRED)
pkg_check_modules(FFTW3F REQUIRED fftw3f)
find_package(SDL2 REQUIRED)
find_package(OpenGL REQUIRED)

# ---------------------------------------------------------------------------
# Dear ImGui (docking) + ImPlot static library
# ---------------------------------------------------------------------------
set(IMGUI_DIR ${CMAKE_CURRENT_SOURCE_DIR}/third_party/imgui)
set(IMPLOT_DIR ${CMAKE_CURRENT_SOURCE_DIR}/third_party/implot)

add_library(imgui_implot STATIC
  ${IMGUI_DIR}/imgui.cpp
  ${IMGUI_DIR}/imgui_draw.cpp
  ${IMGUI_DIR}/imgui_tables.cpp
  ${IMGUI_DIR}/imgui_widgets.cpp
  ${IMGUI_DIR}/backends/imgui_impl_sdl2.cpp
  ${IMGUI_DIR}/backends/imgui_impl_opengl3.cpp
  ${IMPLOT_DIR}/implot.cpp
  ${IMPLOT_DIR}/implot_items.cpp
)
target_include_directories(imgui_implot PUBLIC
  ${IMGUI_DIR}
  ${IMGUI_DIR}/backends
  ${IMPLOT_DIR}
  ${SDL2_INCLUDE_DIRS}
)
target_compile_options(imgui_implot PRIVATE -Wno-all)
target_link_libraries(imgui_implot PUBLIC ${SDL2_LIBRARIES} OpenGL::GL)

# ---------------------------------------------------------------------------
# Core analyzer library (headless: source + dsp + proto + wireshark + engine)
# ---------------------------------------------------------------------------
add_library(rta_core STATIC
  src/core/types.cpp
  src/core/packet_store.cpp
  src/source/sample_ring.cpp
  src/source/mt7927_source.cpp
  src/source/file_source.cpp
  src/dsp/burst_detector.cpp
  src/dsp/demod_gfsk.cpp
  src/dsp/demod_edr.cpp
  src/dsp/demod_mhdt.cpp
  src/dsp/demod_qhs.cpp
  src/dsp/burst_demodulator.cpp
  src/proto/bt_crc_whiten.cpp
  src/proto/bt_crypto.cpp
  src/proto/key_store.cpp
  src/proto/pcapng_writer.cpp
  src/proto/protocol_layer.cpp
  src/wireshark/ws_bridge.cpp
  src/app/engine.cpp
)
target_include_directories(rta_core PUBLIC
  ${CMAKE_CURRENT_SOURCE_DIR}/src
  ${FFTW3F_INCLUDE_DIRS}
)
target_link_libraries(rta_core PUBLIC
  ${FFTW3F_LIBRARIES}
  Threads::Threads
  m
)

# ---------------------------------------------------------------------------
# CLI runner & Unit tests
# ---------------------------------------------------------------------------
add_executable(rt_analyzer_cli src/app/cli_main.cpp)
target_link_libraries(rt_analyzer_cli PRIVATE rta_core)

add_executable(rt_analyzer_tests tests/test_main.cpp)
target_link_libraries(rt_analyzer_tests PRIVATE rta_core)

# ---------------------------------------------------------------------------
# Ellisys-style Dear ImGui + ImPlot desktop application
# ---------------------------------------------------------------------------
if(EXISTS ${CMAKE_CURRENT_SOURCE_DIR}/src/ui/main_ui.cpp)
  add_executable(rt_analyzer
    src/ui/theme.cpp
    src/ui/waterfall_tex.cpp
    src/ui/views_overview.cpp
    src/ui/views_timing.cpp
    src/ui/views_rf_timing.cpp
    src/ui/views_spectrum.cpp
    src/ui/views_details.cpp
    src/ui/views_phy.cpp
    src/ui/views_devices.cpp
    src/ui/app_ui.cpp
    src/ui/main_ui.cpp
  )
  target_link_libraries(rt_analyzer PRIVATE rta_core imgui_implot OpenGL::GL ${SDL2_LIBRARIES} dl /usr/lib/aarch64-linux-gnu/libc_nonshared.a)
endif()
