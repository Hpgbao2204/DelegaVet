#!/bin/bash
# Cluster side of hpc/pull_artifacts.sh: print "<sha256> <remote path> <local path>" for one target
# (a chain id, or "common"). Paths are relative to /datastore/$USER/delegavet.
set -uo pipefail
cd /datastore/$USER/delegavet
t=$1
commit_of() { head -c 2000 "$1" 2>/dev/null | grep -o '"commit": "[0-9a-f]*"' | head -1 | cut -d'"' -f4; }
emit() {  # emit <local prefix> <strip prefix> files...
  local pre=$1 strip=$2; shift 2
  for f in "$@"; do [ -f "$f" ] && echo "$f $pre/${f#$strip/}"; done
}
{
if [ "$t" = common ]; then
  emit data/labels data/labels data/labels/labels.csv data/labels/labels_by_code_*.csv data/labels/annotation_sample_*.csv
  emit data/entrypoints data/entrypoints data/entrypoints/*.hex
  c=$(commit_of runs/vendors/results.jsonl)
  emit "results/${c:-unknown}/vendors" runs/vendors runs/vendors/results.jsonl runs/vendors/e2.jsonl runs/vendors/vendors.json
  s=$(ls -d runs/e2e_smoke* 2>/dev/null | sort -V | tail -1)
  if [ -n "$s" ]; then
    c=$(commit_of "$s/results.jsonl")
    emit "results/${c:-unknown}/smoke" "$s" "$s/results.jsonl" "$s/e2.jsonl"
  fi
else
  D=data/chains/$t; R=runs/chain_$t
  emit "data/$t" "$D" "$D/auths.parquet" "$D/delegates.csv" "$D/code/delegates.csv"
  find "$D/code/hex" -name '*.hex' 2>/dev/null | while read -r f; do echo "$f data/$t/${f#$D/}"; done
  c=$(commit_of "$R/results.jsonl")
  emit "results/${c:-unknown}/chain_$t" "$R" "$R/results.jsonl" "$R/audit.csv" "$R/audit.sample.json" \
    "$R/e2_operator.jsonl" "$R/coinbase_impl.json"
  find "$R/rq4" "$R/e2_real" -type f 2>/dev/null | while read -r f; do echo "$f results/${c:-unknown}/chain_$t/${f#$R/}"; done
fi
} | grep -v -E '\.env|\.sqlite|/cache/|\.ppk|\.pem|\.key$' | while read -r src dst; do
  echo "$(sha256sum "$src" | cut -c1-64) $src $dst"
done
exit 0
