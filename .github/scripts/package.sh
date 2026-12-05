#!/usr/bin/env bash
# package.sh <version> <target triple> <directory holding gantry and gantry-cloud> <output directory>
# Writes one archive per binary: gantry-<version>-<triple>.tar.gz and gantry-cloud-<version>-<triple>.tar.gz.
set -euo pipefail
version=$1 triple=$2 from=$3 out=$4
mkdir -p "$out"
for bin in gantry gantry-cloud; do
  chmod +x "$from/$bin"
  tar -czf "$out/$bin-$version-$triple.tar.gz" -C "$from" "$bin"
done
