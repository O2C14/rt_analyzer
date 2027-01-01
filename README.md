# MT7927 Real-Time Dual-Mode Bluetooth Analyzer (`rt_analyzer`)

Real-time **40 MSps wideband (80 MHz folded)** dual-mode Bluetooth (**BLE 1M/2M + Classic BR 1M / EDR 2M / EDR 3M**) protocol analyzer written in C++17 with a **Dear ImGui (Docking) + ImPlot** Ellisys-style workstation UI and **Wireshark (`tshark`)** as the real-time backend payload dissector.

## Features

- **Real-Time 40 MSps Wideband Front-End**: Consumes zero-drop WFDMA I/Q from the MT7927 SDR daemon (`/tmp/mt7927-sdr.sock`, CBW160 `LO=2442 MHz` covering full `2402–2480 MHz` via `rf_ch ± 40` folding) into a lock-free NEON-accelerated sample ring.
- **Streaming FFTW3f Burst Detector**: 40-point Hann-windowed batched FFT (`10 µs` rows), rolling 25th-percentile noise floor, immediate-neighbor dominance + `±3 MHz / 12 dB` sidelobe suppression, and wideband Wi-Fi OFDM rejection.
- **Dual-Mode Blind Demodulator**:
  - **BLE 1M / 2M**: Polyphase 40→8 MSps DDC (`0.85`/`1.45 MHz` Kaiser LPFs) + 2× BLE 2M upsampler, `atan2f` FM discriminator, `(p90+p10)/2` coarse + frozen balanced Preamble+AA CFO, 8-phase eye-center acquisition, self-normalizing Sign-Transition Gardner CDR, 3-tap FFF + 1-tap DFE fallback retry, and **blind BLE AA + reverse CRC-24 (`CRCInit`)** connection discovery without `CONNECT_IND`.
  - **Classic BR 1M / EDR 2M / EDR 3M**: Barker-prefiltered **BCH(64,30) 1-bit error-correcting blind LAP hunter**, 64-`CLK[6:1]` whitening, 1-packet CRC-16 / multi-packet HEC `(UAP, CLK6)` lock, FEC 2/3 Hamming(15,10), 65-tap RRC (`α=0.4`) matched filter, CFO-invariant RRC envelope sync selection, coherent 10-transition sync CFO pre-estimator, 2nd-order PI decision-directed FOT, and envelope-gated complex Gardner TED.
- **Wireshark Real-Time Dissector**: Persistent streaming `tshark -r - -l -T pdml` pipe (>15,000 pkt/s, `<1 ms` live lag) dissecting DLT 256 (`btle_rf`) and DLT 255 (`btbredr_rf`) up through `L2CAP`, `ATT`, `SMP`, `RFCOMM`, `LMP`, and `SDP`, plus multi-interface `.pcapng` and `.csv` export.
- **Ellisys-Style Workstation UI**: Dockable Protocol Overview (`ImGuiListClipper`), microsecond Instant Timing swimlanes (cursor-anchored zoom & M1/M2 delta cursors), 2.4 GHz Live Spectrum + OpenGL Turbo Waterfall, Wireshark Protocol Details tree synchronized with Raw Hex / ASCII / Bit Inspector, PHY Constellation & FM Eye Inspector, and Devices/Links/Channels view.

## Building (Linux ARM64 / x86_64)

```bash
sudo apt-get install -y cmake g++ pkg-config libfftw3-dev libsdl2-dev libgl-dev tshark
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j$(nproc)
./build/rt_analyzer_tests
```

## Running

```bash
# Live MT7927 capture (auto-detects Wayland/X11)
./tools/run_ui.sh --live

# Offline replay of a recorded 40 MSps .wf0 capture
./tools/run_ui.sh --replay path/to/capture.wf0 --speed 1.0

# Headless CLI capture & PCAPNG export
./build/rt_analyzer_cli --live --dur 10 --lo 2442 --pcapng /tmp/capture.pcapng
```
