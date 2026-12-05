#!/usr/bin/env bash
# Runs the cargo-fuzz targets in fuzz/ for a while each and prints how many inputs each one ran.
# Usage: scripts/fuzz.sh [seconds per target, default 60] [target ...]   (every target when none are named)
# Needs cargo-fuzz (cargo install cargo-fuzz); fuzz/rust-toolchain.toml picks the nightly it builds with.
# Inputs that crash land in fuzz/artifacts/<target>/; reproduce one with
#   (cd fuzz && cargo fuzz run -s none -a <target> artifacts/<target>/<file>)
# and keep it as a regression test next to the code it broke.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
seconds=${1:-60}
shift || true
cd "$root/fuzz"
targets=("$@")
[ ${#targets[@]} -gt 0 ] || mapfile -t targets < <(cargo fuzz list)

# Some dependencies build a cdylib; on macOS that link refuses the libFuzzer hooks it cannot see yet.
if [ "$(uname)" = Darwin ]; then
  export RUSTFLAGS="${RUSTFLAGS:-} -Clink-arg=-Wl,-undefined,dynamic_lookup"
fi
# Without sanitizers (Carrack is safe Rust; panics and overflow are what the targets look for), with debug
# assertions so integer overflow panics, for the toolchain's own host (a static cargo-fuzz build would otherwise
# pick musl).
flags=(-s none -a --target "$(rustc -vV | sed -n 's/^host: //p')")
cargo fuzz build "${flags[@]}"

failed=()
for target in "${targets[@]}"; do
  mkdir -p "corpus/$target"
  printf '\n== %s (%ss)\n' "$target" "$seconds"
  log=$(mktemp)
  if cargo fuzz run "${flags[@]}" "$target" "corpus/$target" "seeds/$target" -- \
    -max_total_time="$seconds" -timeout=20 -rss_limit_mb=4096 -print_final_stats=1 >"$log" 2>&1; then
    runs=$(sed -n 's/^stat::number_of_executed_units: *//p' "$log")
    echo "ok: ${runs:-?} executions, $(find "corpus/$target" -type f | wc -l | tr -d ' ') corpus entries"
  else
    tail -n 60 "$log"
    failed+=("$target")
  fi
  rm -f "$log"
done

if [ ${#failed[@]} -gt 0 ]; then
  echo "FAIL: ${failed[*]} (inputs in fuzz/artifacts/)" >&2
  exit 1
fi
