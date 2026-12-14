#!/usr/bin/env bash
# Makes the Realtek AmebaD core's serial buffer size overridable at build time.
#   boards/wio/patch-realtek-core.sh <path to .../hardware/AmebaD/<version>>
#
# Since 3.1.x, cores/ambd/RingBuffer.h fixes SERIAL_BUFFER_SIZE at 128 bytes. A full
# HTTP request from the SAMD51 overflows that, so flash.sh builds the radio with
# -DSERIAL_BUFFER_SIZE=2048; this wraps the define in #ifndef so the flag takes
# effect (as it does in 3.0.x). Safe to run more than once.
set -euo pipefail
header="$1/cores/ambd/RingBuffer.h"
[[ -f "$header" ]] || { echo "no $header" >&2; exit 1; }
if grep -q '^#ifndef SERIAL_BUFFER_SIZE' "$header"; then
  exit 0
fi
# The file has Windows line endings; keep them.
sed -i -E 's|^#define SERIAL_BUFFER_SIZE 128(\r?)$|#ifndef SERIAL_BUFFER_SIZE\1\n#define SERIAL_BUFFER_SIZE 128\1\n#endif\1|' "$header"
grep -q '^#ifndef SERIAL_BUFFER_SIZE' "$header" || { echo "could not patch $header" >&2; exit 1; }
echo "patched $header"
