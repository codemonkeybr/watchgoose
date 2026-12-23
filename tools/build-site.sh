#!/usr/bin/env bash
# Assembles the setup page (web/) with the built firmware and the SD card files into
# one folder, served as is (GitHub Pages, or locally for testing):
#   boards/wio/build.sh && boards/cyd/build.sh && tools/build-site.sh _site [version]
#   python3 -m http.server -d _site 8000     # Web Serial needs https or localhost
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
out=$(realpath -m "${1:?usage: build-site.sh <out-dir> [version]}")
version=${2:-$(git -C "$repo" describe --tags --always --dirty)}
dist="$repo/boards/wio/dist"
[[ -s "$dist/watchgoose-wio-main.bin" && -d "$dist/radio" ]] || { echo "run boards/wio/build.sh first" >&2; exit 1; }

cyd="$repo/boards/cyd/dist/watchgoose-cyd.bin"
[[ -s "$cyd" ]] || { echo "run boards/cyd/build.sh first" >&2; exit 1; }

rm -rf "$out"
mkdir -p "$out/firmware" "$out/sdcard/cves"
"$repo/tools/make-sdcard.sh" "$out/watchgoose-sdcard.zip"
cp "$repo"/web/*.html "$repo"/web/*.js "$repo"/web/*.css "$out/"
mkdir -p "$out/images" && cp "$repo"/docs/images/*.jpg "$out/images/"
cp "$dist/watchgoose-wio-main.bin" "$cyd" "$out/firmware/"
cat "$dist/SHA256SUMS" "$repo/boards/cyd/dist/SHA256SUMS" > "$out/firmware/SHA256SUMS"
(cd "$dist" && zip -qrX "$out/firmware/watchgoose-wio-radio.zip" radio)
for f in bundle.jsonl manifest.json update.json update.sig; do cp "$repo/sdcard/cves/$f" "$out/sdcard/cves/"; done
printf '{"version": "%s", "commit": "%s"}\n' "$version" "$(git -C "$repo" rev-parse HEAD)" > "$out/firmware/version.json"
echo "site in $out ($version)"
