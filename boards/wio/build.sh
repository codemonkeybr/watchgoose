#!/usr/bin/env bash
# Builds watchgoose for the Wio Terminal into boards/wio/dist/. Never touches a device.
#   ./build.sh         both chips
#   ./build.sh main    only the SAMD51 sketch
# dist/watchgoose-wio-main.bin      SAMD51 application (offset 0x4000, after the bootloader)
# dist/radio/*.bin                  RTL8720DN images for Seeed's ambd_flash_tool
# dist/SHA256SUMS
set -euo pipefail
source "$(dirname "$0")/env.sh"

# 128/256-byte serial buffers overflow on a full HTTP request; both cores allow 2 KB.
# arduino-cli reuses a cached core built without these flags unless told not to
# (--clean), so check the size of the buffers that actually got linked.
version="${WG_VERSION:-$(git -C "$repo" describe --tags --always --dirty 2>/dev/null || echo dev)}"
buffers=(--clean
         --build-property "compiler.c.extra_flags=-DSERIAL_BUFFER_SIZE=2048"
         --build-property "compiler.cpp.extra_flags=-DSERIAL_BUFFER_SIZE=2048 -DWG_VERSION=\"$version\"")
# The radio receives whole alerts (~2 KB rows) in one go: twice that.
radio_buffers=(--clean
         --build-property "compiler.c.extra_flags=-DSERIAL_BUFFER_SIZE=4096"
         --build-property "compiler.cpp.extra_flags=-DSERIAL_BUFFER_SIZE=4096")
nm="$tc/data/packages/Seeeduino/tools/arm-none-eabi-gcc/7-2017q4/bin/arm-none-eabi-nm"
check_buffer() {  # check_buffer <elf> <symbol> <min bytes>
  local hex size=""
  hex=$("$nm" -S -C "$1" | awk -v s="$2" '$4 == s {print $2}')
  [[ -n "$hex" ]] && size=$((16#$hex))
  [[ -n "$size" && "$size" -ge "$3" ]] || { echo "$2 is ${size:-missing} bytes in $1, need $3" >&2; exit 1; }
}

mkdir -p "$dist"
"$cli" compile "${buffers[@]}" --library "$repo/core" --library "$repo/ui" --library "$repo/app" \
  --build-path "$root/.build/main" --fqbn "$fqbn" "$root/main"
check_buffer "$root/.build/main/main.ino.elf" Serial2 4096   # rx + tx ring
cp "$root/.build/main/main.ino.bin" "$dist/watchgoose-wio-main.bin"

if [[ "${1:-all}" != main ]]; then
  "$root/patch-realtek-core.sh" "$radio_platform"
  # The tool folder ships images of its own; they must not pass as ours.
  for image in "${radio_images[@]}"; do rm -f "$radio_tools/$image"; done
  ARDUINO_DIRECTORIES_DATA="$realtek" "$cli" compile "${radio_buffers[@]}" \
    --library "$repo/decoys" --build-path "$root/.build/radio" --fqbn "$radio_fqbn" "$root/radio"
  check_buffer "$root/.build/radio/application.axf" rx_buffer0 4096
  mkdir -p "$dist/radio"
  for image in "${radio_images[@]}"; do
    [[ -s "$radio_tools/$image" ]] || { echo "Build produced no $image" >&2; exit 1; }
    cp "$radio_tools/$image" "$dist/radio/"
  done
fi

(cd "$dist" && find . -name '*.bin' | sort | xargs sha256sum > SHA256SUMS && cat SHA256SUMS)
