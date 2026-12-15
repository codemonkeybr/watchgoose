#!/usr/bin/env bash
# Builds core/ for the PC and checks it: sample attacks against sdcard/cves, and the
# signed-update path with a throwaway key. Run after every trap regeneration.
# Never touches a device. Exit code: non-zero if anything failed.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
json="${TOOLCHAIN:-$root/../.toolchain}/user/libraries/ArduinoJson/src"
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
core=("$root/core/src/traps.cpp" "$root/core/src/text.cpp" "$root/core/src/update.cpp"
      "$root/core/src/alerts.cpp"
      "$root/core/src/monocypher/monocypher.c" "$root/core/src/monocypher/monocypher-ed25519.c")
build() {  # build <name> <source>
  g++ -std=c++17 -O1 -x c++ -I"$root/tests/stubs" -I"$root/core/src" -I"$json" \
      -include Seeed_Arduino_FS.h -o "$out/$1" "$2" "${core[@]}"
}

echo "== traps"
build traps_test "$root/tests/traps_test.cpp"
"$out/traps_test" "$root/sdcard"

echo "== signed updates"
build update_test "$root/tests/update_test.cpp"
openssl genpkey -algorithm ed25519 -out "$out/key.pem" 2>/dev/null
openssl pkey -in "$out/key.pem" -pubout -outform DER | tail -c 32 > "$out/key.pub"
openssl pkeyutl -sign -inkey "$out/key.pem" -rawin -in "$root/sdcard/cves/update.json" -out "$out/update.sig"
"$out/update_test" "$root/sdcard/cves/update.json" "$out/update.sig" "$out/key.pub" \
    "$root/sdcard/cves/bundle.jsonl"

echo "== alerts"
build alerts_test "$root/tests/alerts_test.cpp"
"$out/alerts_test"

echo "== web flasher"
node "$root/tests/web_test.mjs"
