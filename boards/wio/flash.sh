#!/usr/bin/env bash
# Builds watchgoose for the Wio Terminal and flashes it. Overwrites what is on the device.
#   ./flash.sh         both chips (RTL8720: erase + flash, then the SAMD51 sketch)
#   ./flash.sh main    only the SAMD51 sketch (fast; the radio keeps its firmware)
set -euo pipefail
root=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$root/../.." && pwd)
# arduino-cli, both board cores, the Realtek flash tool and a Python venv
# (see README.md); by default next to the repository.
tc="${TOOLCHAIN:-$repo/../.toolchain}"
export ARDUINO_DIRECTORIES_DATA="$tc/data"
export ARDUINO_DIRECTORIES_DOWNLOADS="$tc/dl"
export ARDUINO_DIRECTORIES_USER="$tc/user"
cli="$tc/bin/arduino-cli"
fqbn=Seeeduino:samd:seeed_wio_terminal
port=${PORT:-/dev/ttyACM0}
# 128/256-byte serial buffers overflow on a full HTTP request; both cores allow 2 KB.
# arduino-cli reuses a cached core built without these flags unless told not to
# (--clean), so check the size of the buffers that actually got linked.
buffers=(--clean
         --build-property "compiler.c.extra_flags=-DSERIAL_BUFFER_SIZE=2048"
         --build-property "compiler.cpp.extra_flags=-DSERIAL_BUFFER_SIZE=2048")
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

"$cli" compile "${buffers[@]}" --library "$repo/core" --library "$repo/ui" --build-path "$root/.build/main" --fqbn "$fqbn" "$root/main"
check_buffer "$root/.build/main/main.ino.elf" Serial2 4096   # rx + tx ring

if [[ "${1:-all}" != main ]]; then
  # The radio uses Realtek's own AmebaD core (newer Wi-Fi driver, lwIP and TLS than
  # the 3.0.5 in Seeed's index), kept in its own arduino-cli data folder. The
  # RTL8720DN is the chip of the Ai-Thinker BW16 board.
  realtek="${REALTEK_DATA:-$tc/data-realtek}"
  platform="$realtek/packages/realtek/hardware/AmebaD/3.1.9"
  tools="$realtek/packages/realtek/tools/ameba_d_tools/1.1.3"
  "$root/patch-realtek-core.sh" "$platform"
  # The tool folder ships images of its own; they must not pass as ours.
  images=(km0_boot_all.bin km4_boot_all.bin km0_km4_image2.bin)
  for image in "${images[@]}"; do rm -f "$tools/$image"; done
  ARDUINO_DIRECTORIES_DATA="$realtek" "$cli" compile "${radio_buffers[@]}" \
    --build-path "$root/.build/radio" --fqbn realtek:AmebaD:Ai-Thinker_BW16 "$root/radio"
  check_buffer "$root/.build/radio/application.axf" rx_buffer0 4096
  mkdir -p "$root/dist"
  for image in "${images[@]}"; do
    [[ -s "$tools/$image" ]] || { echo "Build produced no $image" >&2; exit 1; }
    cp "$tools/$image" "$root/dist/"
  done

  # Erase first, or an older copy in the other slot may keep booting.
  cd "$tc/ambd_flash_tool"
  for step in erase "flash -d $root/dist"; do
    # shellcheck disable=SC2086
    "$tc/venv/bin/python" ambd_flash_tool.py $step | tee "$tc/flash.log" | grep -E 'Flashing|sent|Success|Error' || true
    grep -q 'Success!' "$tc/flash.log" || { echo "Failed: $step (see $tc/flash.log)" >&2; exit 1; }
  done
fi

"$cli" upload --input-dir "$root/.build/main" --fqbn "$fqbn" -p "$port" "$root/main"
echo "Done."
