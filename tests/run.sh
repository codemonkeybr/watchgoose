#!/usr/bin/env bash
# Builds core/src/traps.cpp for the PC and checks sample attacks against sdcard/cves.
# Run after every trap regeneration. Never touches the device.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
json="${TOOLCHAIN:-$root/../.toolchain}/user/libraries/ArduinoJson/src"
out=$(mktemp -d)
g++ -std=c++17 -O1 -I"$root/tests/stubs" -I"$root/core/src" -I"$json" -include Seeed_Arduino_FS.h \
    -o "$out/traps_test" "$root/tests/traps_test.cpp" "$root/core/src/traps.cpp"
"$out/traps_test" "$root/sdcard"
