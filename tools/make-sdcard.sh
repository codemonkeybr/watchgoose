#!/usr/bin/env bash
# Zips the SD card template: the config files to edit, instructions and the traps.
#   tools/make-sdcard.sh watchgoose-sdcard.zip
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
out=$(realpath -m "${1:?usage: make-sdcard.sh <out.zip>}")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/config" "$tmp/cves"
cp "$repo/sdcard/README.txt" "$tmp/"
cp "$repo/sdcard/config/wifi.example.json" "$tmp/config/wifi.json"
cp "$repo/sdcard/config/honeypot.json" "$repo/sdcard/config/alerts.example.json" "$tmp/config/"
for f in bundle.jsonl manifest.json update.json update.sig; do cp "$repo/sdcard/cves/$f" "$tmp/cves/"; done
rm -f "$out"
(cd "$tmp" && zip -qrX "$out" README.txt config cves)
