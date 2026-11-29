#!/bin/bash
# Losslessly compress the raw export CSVs of chains that already have their Parquet, one file at a time:
# zstd -> zstd -t -> decompress to stdout and compare sha256 with the original -> only then remove the
# original. Every file gets a manifest line "<sha256 csv> <sha256 zst> <name>" in data/type4/MANIFEST.zst.
# Usage: compress_csv.sh <chain> [<chain> ...]
set -uo pipefail
T=/datastore/$USER/delegavet/data/type4
LEVEL=${DV_ZSTD_LEVEL:-10}
for C in "$@"; do
  [ -f /datastore/$USER/delegavet/data/chains/$C/auths.parquet ] || { echo "chain $C: no Parquet yet, skipped"; continue; }
  for f in $T/auths_${C}_*.csv; do
    [ -f "$f" ] || continue
    [ -e "$f.done" ] || { echo "$f: segment not finished, skipped"; continue; }
    z="$f.zst"
    zstd -q -f -$LEVEL -T${SLURM_CPUS_PER_TASK:-4} -o "$z" "$f" || { echo "$f: compression failed"; rm -f "$z"; continue; }
    zstd -q -t "$z" || { echo "$f: zstd -t failed"; rm -f "$z"; continue; }
    h1=$(sha256sum < "$f" | cut -c1-64)
    h2=$(zstd -q -dc "$z" | sha256sum | cut -c1-64)
    hz=$(sha256sum < "$z" | cut -c1-64)
    if [ "$h1" = "$h2" ]; then
      echo "$h1 $hz $(basename "$f")" >> $T/MANIFEST.zst
      rm -f -- "$f"
      echo "$(basename "$f"): $(stat -c %s "$z") bytes compressed, verified, original removed"
    else
      echo "$f: round trip differs ($h1 vs $h2), kept original"; rm -f "$z"
    fi
  done
done
