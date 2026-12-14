# Sourced by build.sh and flash.sh: where the toolchain is and how arduino-cli runs.
# TOOLCHAIN defaults to a .toolchain folder next to the repository; tools/setup-toolchain.sh
# fills it.
root=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd "$root/../.." && pwd)
tc="${TOOLCHAIN:-$repo/../.toolchain}"
export ARDUINO_DIRECTORIES_DATA="$tc/data"
export ARDUINO_DIRECTORIES_DOWNLOADS="$tc/dl"
export ARDUINO_DIRECTORIES_USER="$tc/user"
cli="$tc/bin/arduino-cli"
fqbn=Seeeduino:samd:seeed_wio_terminal
# The radio uses Realtek's own AmebaD core (newer Wi-Fi driver, lwIP and TLS than the
# 3.0.5 in Seeed's index), kept in its own arduino-cli data folder. The RTL8720DN is
# the chip of the Ai-Thinker BW16 board.
realtek="${REALTEK_DATA:-$tc/data-realtek}"
radio_fqbn=realtek:AmebaD:Ai-Thinker_BW16
radio_platform="$realtek/packages/realtek/hardware/AmebaD/3.1.9"
radio_tools="$realtek/packages/realtek/tools/ameba_d_tools/1.1.3"
radio_images=(km0_boot_all.bin km4_boot_all.bin km0_km4_image2.bin)
dist="$root/dist"
