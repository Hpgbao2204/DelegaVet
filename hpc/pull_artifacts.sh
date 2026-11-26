#!/bin/bash
# Pull data and results from the cluster to the laptop, incrementally (a file is fetched only if its
# sha256 differs from the local copy). Runs in Git Bash on the laptop; uses PuTTY plink with the agent.
#
#   bash hpc/pull_artifacts.sh 10            # Optimism data + results
#   bash hpc/pull_artifacts.sh 10 8453 1     # several chains
#   bash hpc/pull_artifacts.sh common        # labels, entry points, vendor and smoke results
#
# Layout under $DEST (outside the git repository):
#   data/<chain>/        auths.parquet, delegates.csv, code/delegates.csv, code/hex/<code id>.hex
#   data/labels/         labels.csv (with source URL), labels_by_code_<chain>.csv
#   results/<commit>/chain_<chain>/   results.jsonl, audit, rq4/, e2_real/, e2_operator, coinbase_impl
#   results/<commit>/vendors/, results/<commit>/smoke/
# Never pulled: .env, cache/ (RPC sqlite may embed endpoint URLs), keys, decompiler work and caches.
set -euo pipefail
PLINK=${PLINK:-"/c/Program Files/PuTTY/plink.exe"}
HOST=${HPC_HOST:-dungtrt@hpc.uit.edu.vn}
ROOT=/datastore/dungtrt/delegavet
DEST=${DEST:-"$(cd "$(dirname "$0")/../.." && pwd)/artifacts"}

# remote manifest (hpc/manifest.sh, synced with the code): "<sha256> <remote path> <local path>"
manifest() { "$PLINK" -batch -agent "$HOST" "bash $ROOT/code/hpc/manifest.sh $1"; }

pull() {
  local t=$1 need=() n=0
  mkdir -p "$DEST"
  local man; man=$(manifest "$t") || { echo "$t: manifest failed"; return 1; }
  [ -n "$man" ] || { echo "$t: nothing on the cluster yet"; return; }
  local list="$DEST/.pull_$t.list"; : > "$list"
  while read -r sha src dst; do
    n=$((n + 1))
    if [ -f "$DEST/$dst" ] && [ "$(sha256sum "$DEST/$dst" | cut -c1-64)" = "$sha" ]; then continue; fi
    echo "$src $dst" >> "$list"
  done <<< "$man"
  local k; k=$(wc -l < "$list")
  echo "$t: $n files, $k to fetch"
  [ "$k" -gt 0 ] || return 0
  # one tar stream for all changed files, unpacked into a staging dir, then moved to their local names
  local stage="$DEST/.stage_$t"; rm -rf "$stage"; mkdir -p "$stage"
  cut -d" " -f1 "$list" | "$PLINK" -batch -agent "$HOST" "cd $ROOT && tar cf - -T -" | tar xf - -C "$stage"
  while read -r src dst; do mkdir -p "$(dirname "$DEST/$dst")"; mv "$stage/$src" "$DEST/$dst"; done < "$list"
  rm -rf "$stage"
  # verify against the remote manifest
  local bad=0
  while read -r sha src dst; do
    [ "$(sha256sum "$DEST/$dst" | cut -c1-64)" = "$sha" ] || { echo "MISMATCH $dst"; bad=1; }
  done <<< "$man"
  echo "$man" | awk '{print $1"  "$3}' > "$DEST/.SHA256SUMS_$t"
  [ $bad = 0 ] && echo "$t: verified"
}

for t in "$@"; do pull "$t"; done
