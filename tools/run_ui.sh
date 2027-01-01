#!/usr/bin/env bash
# Launch MT7927 Real-Time Ellisys-Style Bluetooth Analyzer on Linux ARM64 Host
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="$DIR/build/rt_analyzer"

# Auto-detect live GNOME Wayland or X11 display if launched from SSH
if [ -z "${WAYLAND_DISPLAY:-}" ] && [ -z "${DISPLAY:-}" ]; then
  if [ -S "/run/user/$(id -u)/wayland-0" ]; then
    export XDG_RUNTIME_DIR="/run/user/$(id -u)"
    export WAYLAND_DISPLAY=wayland-0
    export SDL_VIDEODRIVER=wayland
  elif [ -S "/tmp/.X11-unix/X0" ]; then
    export DISPLAY=:0
  fi
fi

# If --live passed, ensure MT7927 SDR daemon is running
for arg in "$@"; do
  if [ "$arg" = "--live" ] && [ ! -S /tmp/mt7927-sdr.sock ]; then
    echo "Starting MT7927 SDR daemon (LO=2442 MHz)..."
    sudo ${MT7927_CTL:-$HOME/mt7927_sdr_work/mt7927_sdr_ctl.sh} start 2442
  fi
done

exec "$BIN" "$@"
