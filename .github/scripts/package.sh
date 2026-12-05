#!/usr/bin/env bash
# package.sh <version> <target triple> <directory holding carrack and carrack-cloud> <output directory>
# Writes one archive per binary: carrack-<version>-<triple>.tar.gz and carrack-cloud-<version>-<triple>.tar.gz.
set -euo pipefail
version=$1 triple=$2 from=$3 out=$4
mkdir -p "$out"
for bin in carrack carrack-cloud; do
  chmod +x "$from/$bin"
  tar -czf "$out/$bin-$version-$triple.tar.gz" -C "$from" "$bin"
done
