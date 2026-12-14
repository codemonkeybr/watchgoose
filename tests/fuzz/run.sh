#!/usr/bin/env bash
# Fuzzes the code that reads outside data, on the PC (never touches a device):
#   tests/fuzz/run.sh [seconds per target, default 60] [target...]
# Targets: request (attacker requests), row (radio serial rows), bundle (trap files),
# update (update.json, signatures, update URLs), alerts (alerts.json, alert messages).
# Needs clang with libFuzzer. Work files go to .fuzz/ (git-ignored); a crash leaves
# its input in .fuzz/<target>/crash-* and makes this script fail.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
json="${TOOLCHAIN:-$root/../.toolchain}/user/libraries/ArduinoJson/src"
seconds=${1:-60}
shift || true
targets=("${@:-request row bundle update alerts}")
read -r -a targets <<< "${targets[*]}"
work="$root/.fuzz"
mkdir -p "$work"
export WATCHGOOSE_SDCARD="$root/sdcard"
export ASAN_OPTIONS=detect_leaks=0  # the trap tables live for the whole run on purpose
export UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1

for t in "${targets[@]}"; do
  bin="$work/$t/fuzz_$t"
  mkdir -p "$work/$t/corpus"
  clang++ -std=c++17 -g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined \
    -I"$root/tests/stubs" -I"$root/core/src" -I"$json" -include Seeed_Arduino_FS.h \
    -o "$bin" -x c++ "$root/tests/fuzz/fuzz_$t.cc" "$root/core/src/traps.cpp" "$root/core/src/text.cpp" \
    "$root/core/src/update.cpp" "$root/core/src/alerts.cpp" "$root/core/src/monocypher/monocypher.c" \
    "$root/core/src/monocypher/monocypher-ed25519.c"
  cp -n "$root/tests/fuzz/seeds/$t/"* "$work/$t/corpus/" 2>/dev/null || true
  echo "== $t: ${seconds}s"
  (cd "$work/$t" && "$bin" -max_total_time="$seconds" -max_len=4096 -print_final_stats=1 corpus 2>&1 |
    grep -E 'stat::number_of_executed_units|stat::peak_rss|ERROR|SUMMARY|^#.*DONE|Test unit written' || true)
  if ls "$work/$t"/crash-* "$work/$t"/leak-* "$work/$t"/timeout-* >/dev/null 2>&1; then
    echo "FAILED: $t found a problem, input saved in $work/$t" >&2
    exit 1
  fi
done
echo "no problems found"
