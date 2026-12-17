#!/usr/bin/env bash
# Installs everything the boards need into $TOOLCHAIN (default: ../.toolchain next to
# the repository), with pinned versions. Safe to run again; used by CI.
#   tools/setup-toolchain.sh                 build tools only (what CI needs)
#   tools/setup-toolchain.sh --flash-tools   also Seeed's ambd_flash_tool and a Python
#                                            venv, to flash the RTL8720 (flash.sh)
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
tc="${TOOLCHAIN:-$repo/../.toolchain}"

CLI_VERSION=1.6.0
SEEED_INDEX=https://files.seeedstudio.com/arduino/package_seeeduino_boards_index.json
SEEED_CORE=Seeeduino:samd@1.8.6
# Realtek's own index: Seeed's mirror stops at 3.0.5.
REALTEK_INDEX=https://github.com/ambiot/ambd_arduino/raw/master/Arduino_package/package_realtek_amebad_index.json
REALTEK_CORE=realtek:AmebaD@3.1.9
LIBRARIES=("Seeed Arduino FS@2.1.5" "ArduinoJson@7.4.3")
# The CYD has its own data and library folders: Seeed's core bundles another TFT_eSPI.
ESP32_INDEX=https://espressif.github.io/arduino-esp32/package_esp32_index.json
ESP32_CORE=esp32:esp32@3.3.13
ESP32_LIBRARIES=("TFT_eSPI@2.5.43" "ArduinoJson@7.4.3")
FLASH_TOOL=https://github.com/Seeed-Studio/ambd_flash_tool
FLASH_TOOL_COMMIT=de56db9  # tested; the tool has had no release tags

mkdir -p "$tc/bin" "$tc/dl"
export ARDUINO_DIRECTORIES_DOWNLOADS="$tc/dl" ARDUINO_DIRECTORIES_USER="$tc/user"
cli="$tc/bin/arduino-cli"

if ! "$cli" version 2>/dev/null | grep -q "Version: $CLI_VERSION"; then
  echo "== arduino-cli $CLI_VERSION"
  base="https://github.com/arduino/arduino-cli/releases/download/v$CLI_VERSION"
  archive="arduino-cli_${CLI_VERSION}_Linux_64bit.tar.gz"
  curl -fsSL -o "$tc/dl/$archive" "$base/$archive"
  curl -fsSL -o "$tc/dl/$CLI_VERSION-checksums.txt" "$base/$CLI_VERSION-checksums.txt"
  (cd "$tc/dl" && grep " $archive\$" "$CLI_VERSION-checksums.txt" | sha256sum -c -)
  tar -xzf "$tc/dl/$archive" -C "$tc/bin" arduino-cli
fi

echo "== $SEEED_CORE and libraries"
export ARDUINO_DIRECTORIES_DATA="$tc/data"
"$cli" core update-index --additional-urls "$SEEED_INDEX"
"$cli" core install "$SEEED_CORE" --additional-urls "$SEEED_INDEX"
"$cli" lib update-index
"$cli" lib install "${LIBRARIES[@]}"

echo "== $REALTEK_CORE (separate data folder)"
export ARDUINO_DIRECTORIES_DATA="$tc/data-realtek"
"$cli" core update-index --additional-urls "$REALTEK_INDEX"
"$cli" core install "$REALTEK_CORE" --additional-urls "$REALTEK_INDEX"
"$repo/boards/wio/patch-realtek-core.sh" "$tc/data-realtek/packages/realtek/hardware/AmebaD/${REALTEK_CORE##*@}"

echo "== $ESP32_CORE and libraries (Cheap Yellow Display)"
export ARDUINO_DIRECTORIES_DATA="$tc/data-esp32"
"$cli" core update-index --additional-urls "$ESP32_INDEX"
"$cli" core install "$ESP32_CORE" --additional-urls "$ESP32_INDEX"
ARDUINO_DIRECTORIES_USER="$tc/user-esp32" "$cli" lib update-index
ARDUINO_DIRECTORIES_USER="$tc/user-esp32" "$cli" lib install "${ESP32_LIBRARIES[@]}"

if [[ "${1:-}" == --flash-tools ]]; then
  echo "== ambd_flash_tool and Python venv"
  if [[ ! -d "$tc/ambd_flash_tool/.git" ]]; then
    git clone -q "$FLASH_TOOL" "$tc/ambd_flash_tool"
  fi
  git -C "$tc/ambd_flash_tool" checkout -q "$FLASH_TOOL_COMMIT"
  [[ -x "$tc/venv/bin/python" ]] || python3 -m venv "$tc/venv"
  "$tc/venv/bin/pip" install -q pyserial click colorama
fi
echo "toolchain ready in $tc"
