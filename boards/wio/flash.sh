#!/usr/bin/env bash
# Builds watchgoose for the Wio Terminal (build.sh) and flashes it. Overwrites what is
# on the device.
#   ./flash.sh         both chips (RTL8720: erase + flash, then the SAMD51 sketch)
#   ./flash.sh main    only the SAMD51 sketch (fast; the radio keeps its firmware)
# Flashing the radio needs Seeed's ambd_flash_tool and a Python venv in the toolchain
# (tools/setup-toolchain.sh --flash-tools).
set -euo pipefail
source "$(dirname "$0")/env.sh"
port=${PORT:-/dev/ttyACM0}

"$root/build.sh" "${1:-all}"

if [[ "${1:-all}" != main ]]; then
  # Erase first, or an older copy in the other slot may keep booting.
  cd "$tc/ambd_flash_tool"
  for step in erase "flash -d $dist/radio"; do
    # shellcheck disable=SC2086
    "$tc/venv/bin/python" ambd_flash_tool.py $step | tee "$tc/flash.log" | grep -E 'Flashing|sent|Success|Error' || true
    grep -q 'Success!' "$tc/flash.log" || { echo "Failed: $step (see $tc/flash.log)" >&2; exit 1; }
  done
fi

"$cli" upload --input-dir "$root/.build/main" --fqbn "$fqbn" -p "$port" "$root/main"
echo "Done."
