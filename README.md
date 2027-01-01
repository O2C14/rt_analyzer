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
# Open the workstation UI in IDLE state (no automatic capture on startup)
./tools/run_ui.sh

# Auto-start live MT7927 capture or offline .wf0 replay (optional debug/automation flags)
./tools/run_ui.sh --live --auto-start
./tools/run_ui.sh --replay path/to/capture.wf0 --auto-start --speed 1.0 [--show-mhdt]

# Headless CLI capture & PCAPNG export
./build/rt_analyzer_cli --live --dur 10 --lo 2442 --pcapng /tmp/capture.pcapng
```

## High-Throughput mHDT & Matched-Filter Sync Enhancements

- **Continuous-FM Matched-Filter Access Code Sync & CFO (`src/dsp/demod_gfsk.cpp`)**:
  - Generates the ideal `BT=0.5` GFSK instantaneous-frequency template for the 64-bit Classic Sync Word, refines sample-level timing via zero-mean continuous-FM cross-correlation, and computes data-unbiased least-squares CFO and modulation amplitude across all `64 * sps` samples.
- **Wideband mHDT (4M / 6M / 8M) Capture & Real-Time Demodulation (`src/dsp/burst_detector.cpp`, `src/dsp/demod_mhdt.cpp`)**:
  - Wideband burst detector classifies 20 MHz Wi-Fi OFDM (`>= 12` contiguous 1 MHz bins) for rejection while collapsing 4–11 MHz wideband Bluetooth mHDT bursts to a single sticky center bin (`bw_bins`), preventing mid-burst channel splitting.
  - Multi-rate real-time mHDT demodulator (`src/dsp/demod_mhdt.cpp`) reusing a shared 21-tap `sps=5` (`alpha=0.4`) RRC matched filter across 20 MSps (`4.000 Msps`) and 10 MSps (`2.000 Msps`):
    - **mHDT 8M (8 Mbps)**: 4.000 Msps pi/4-DQPSK, 8 us CW preamble, 11-symbol 4 Msps EDR Sync (`±2 MHz` 4-quadrant pull-in), 18-symbol all-zero trailer.
    - **mHDT 4M (4 Mbps)**: 2.000 Msps pi/4-DQPSK, 10 us CW preamble, 11-symbol 2 Msps EDR Sync (`±1 MHz` 4-quadrant pull-in), 10-symbol all-zero trailer.
    - **mHDT 6M (6 Mbps)**: 2.000 Msps 8DPSK (3 bits/symbol), CW preamble, 11-symbol 2 Msps EDR Sync (`±1 MHz` 8-sector pull-in), 8-cluster constellation & RMS EVM %.

## Workstation UI, Timing Anchors & Retroactive Decryption

- **Global Filters & Selectable Time Units**:
  - **CRC OK** applies globally across `Protocol Overview`, `Instant Timing View`, and `RF Channel Timing View`.
  - **Show mHDT** defaults to **OFF** (mHDT bursts are still captured and stored in the background, and can be toggled on at any time or via `--show-mhdt`).
  - **Time Unit (`s / ms / us / ns`)** scales timestamps, deltas, axis ticks, and anchor measurements across all views.
  - Launching `./build/rt_analyzer` starts in **IDLE** state unless `--auto-start` is explicitly supplied.
- **Synchronized Timing Views**:
  - **Instant Timing View**: 6 PHY swimlanes including a dedicated **`mHDT`** row, RSSI-modulated packet icon brightness, shared time anchors, and click-to-jump synchronization with `Protocol Overview`.
  - **RF Channel Timing View**: Docked beside `Protocol Overview`, rendering exact per-channel (`Ch 0..78`, `2402–2480 MHz`) rows with RSSI brightness, synchronized selection highlight, multi-anchor add/delete/drag with **packet-edge snapping**, right-side chronological anchor timestamps, and **adjacent-anchor `Δt` overlay on hover**.
- **Automatic Encryption Detection, Key Persistence & Secondary Wireshark Dissection (`src/proto/bt_crypto.*`, `src/proto/key_store.*`)**:
  - Automatically distinguishes plaintext vs. encrypted BLE and Classic BR/EDR links; marks plaintext Classic BR/EDR frames with DLT 255 `0x0008` (`bredr_payload_decrypted`) so Wireshark dissects `L2CAP` / `RFCOMM` / `SDP` / `AVDTP` / `LMP` instead of displaying `Encrypted Data`.
  - Captures BLE `SKDm/IVm` (`LL_ENC_REQ`) and `SKDs/IVs` (`LL_ENC_RSP`), persists user keys (`BLE_LTK`, `BLE_SK_IV`, `BREDR_E0`, `BREDR_AES_CCM`) in `~/.config/rt_analyzer/keys.json` (auto-loaded on startup), and supports retroactive per-device decryption with automatic secondary Wireshark re-dissection.
