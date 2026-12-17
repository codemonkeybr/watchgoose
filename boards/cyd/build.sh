#!/usr/bin/env bash
# Builds watchgoose for the Cheap Yellow Display (ESP32-2432S028R) into
# boards/cyd/dist/. Never touches a device.
#   ./build.sh
# The ESP32 core and its TFT_eSPI live in their own arduino-cli folders
# (data-esp32/, user-esp32/): the Wio's core bundles another TFT_eSPI.
set -euo pipefail
root=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$root/../.." && pwd)
tc="${TOOLCHAIN:-$repo/../.toolchain}"
export ARDUINO_DIRECTORIES_DATA="$tc/data-esp32" ARDUINO_DIRECTORIES_DOWNLOADS="$tc/dl" \
       ARDUINO_DIRECTORIES_USER="$tc/user-esp32"
cli="$tc/bin/arduino-cli"
sketch=main
# 4 MB flash, no PSRAM. huge_app: one 3 MB app partition (no firmware OTA).
fqbn=esp32:esp32:esp32:PartitionScheme=huge_app,FlashFreq=40,FlashMode=dio${CYD_DEBUG:+,DebugLevel=debug}

# TFT_eSPI is configured here instead of in its User_Setup.h. ILI9341_2_DRIVER is
# the variant these boards need; colors and mirroring were checked on the device.
tft=(-DUSER_SETUP_LOADED=1 -DILI9341_2_DRIVER=1 -DTFT_WIDTH=240 -DTFT_HEIGHT=320
     -DUSE_HSPI_PORT=1 -DTFT_MISO=12 -DTFT_MOSI=13 -DTFT_SCLK=14 -DTFT_CS=15 -DTFT_DC=2
     -DTFT_RST=-1 -DTFT_BL=21 -DTFT_BACKLIGHT_ON=HIGH
     -DLOAD_GLCD=1 -DLOAD_FONT2=1 -DLOAD_FONT4=1 -DLOAD_GFXFF=1 -DSMOOTH_FONT=1
     -DSPI_FREQUENCY=40000000 -DSPI_READ_FREQUENCY=16000000
     -DUI_HISTORY=24)  # RAM: see boards/cyd/main/main.ino, tlsOpen
version="${WG_VERSION:-$(git -C "$repo" describe --tags --always --dirty 2>/dev/null || echo dev)}"
flags="${tft[*]} -DWG_VERSION=\"$version\""

mkdir -p "$root/dist"
"$cli" compile --fqbn "$fqbn" --library "$repo/core" --library "$repo/ui" --library "$repo/app" \
  --library "$repo/decoys" \
  --build-property "compiler.cpp.extra_flags=$flags" --build-property "compiler.c.extra_flags=$flags" \
  --build-path "$root/.build/$sketch" "$root/$sketch"
cp "$root/.build/$sketch/$sketch.ino.merged.bin" "$root/dist/watchgoose-cyd.bin"
(cd "$root/dist" && sha256sum ./watchgoose-cyd.bin > SHA256SUMS)
ls -l "$root/dist/watchgoose-cyd.bin"
