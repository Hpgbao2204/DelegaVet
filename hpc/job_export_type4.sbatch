#!/bin/bash
#SBATCH --job-name=dv_type4
#SBATCH --output=/datastore/%u/delegavet/logs/type4_%j.out
#SBATCH --error=/datastore/%u/delegavet/logs/type4_%j.err
#SBATCH --account=uit
#SBATCH --partition=normal
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=8
# 30 exporter processes are I/O-bound; 4 CPUs are enough
#SBATCH --mem=32G
#SBATCH --time=3-00:00:00
#SBATCH --gres=gpu:2g.35gb:1
# Export every type-4 transaction with its authorizations, activation to the cut-off, for each chain,
# then download the code of every delegate. Network-bound; the GPU slice is only the mandatory minimum.
set -uo pipefail
source /datastore/$USER/delegavet/code/hpc/env.sh
set -a; source $DV/.env; set +a          # keys stay in the environment, never echoed
cd $DV_CODE
OUT=$DV/data/type4; mkdir -p $OUT
CUTOFF=${DV_CUTOFF:-2026-09-30T23:59:59}
# Start blocks are on or before each chain's EIP-7702 activation; earlier blocks simply hold no type 4.
declare -A START=([1]=22400000 [56]=47000000 [8453]=29000000 [42161]=330000000 [10]=135000000)
SEG=${DV_SEGMENTS:-6}   # each chain's block range is split into SEG segments exported concurrently
export_segment() {  # retries a segment until it finishes; the exporter resumes from its checkpoint
  local chain=$1 from=$2 to=$3 tag=$4
  local csv=$OUT/auths_${chain}_$tag.csv log=$OUT/export_${chain}_$tag.log
  [ -e $csv.done ] && return 0
  for attempt in $(seq 1 30); do
    $VENV/bin/python -m collect.hypersync_type4 --chain $chain --from-block $from --to-block $to --out $csv >> $log 2>&1
    tail -1 $log | grep -q '^done:' && { date > $csv.done; return 0; }
    echo "attempt $attempt failed, retrying" >> $log
    sleep 30
  done
  return 1
}
# One process per chain (HyperSync rate-limits a token, so more processes only collect 429s); the
# segments of a chain run one after another, and finished segments are skipped.
export_chain() {
  local chain=$1 END step a b
  END=$(( $($VENV/bin/python -m collect.block_at $chain $CUTOFF) + 1 ))   # exclusive
  echo "chain $chain: blocks ${START[$chain]}..$END in $SEG segments (cut-off $CUTOFF)"
  step=$(( (END - ${START[$chain]} + SEG - 1) / SEG ))
  for k in $(seq 0 $((SEG - 1))); do
    a=$(( ${START[$chain]} + k * step )); b=$(( a + step < END ? a + step : END ))
    if [ -n "${DV_PARALLEL:-}" ]; then
      # one chain left: its segments share the token's rate; at most DV_PARALLEL run at once (429s)
      while [ "$(jobs -rp | wc -l)" -ge "${DV_PARALLEL}" ]; do wait -n; done
      export_segment $chain $a $b $k &
    else
      export_segment $chain $a $b $k
    fi
  done
  wait
}
for chain in ${DV_CHAINS:-1 56 8453 42161 10}; do
  export_chain $chain &
done
wait
missing=0
for chain in ${DV_CHAINS:-1 56 8453 42161 10}; do
  for k in $(seq 0 $((SEG - 1))); do
    [ -e $OUT/auths_${chain}_$k.csv.done ] || { echo "chain $chain segment $k NOT exported"; missing=1; }
  done
done
[ -n "${DV_EXPORT_ONLY:-}" ] && exit $missing
[ $missing = 0 ] || exit 1   # downstream jobs wait on afterok
# Delegate code, one RPC batch per 50 addresses, cached
$VENV/bin/python - <<'PY'
import csv, glob, os
out = os.environ["DV"] + "/data/type4/delegates_index.csv"
seen = set()
with open(out, "w", newline="") as fh:
    w = csv.writer(fh); w.writerow(["chain", "delegate"])
    for f in sorted(glob.glob(os.environ["DV"] + "/data/type4/auths_*.csv")):
        for row in csv.DictReader(open(f)):
            k = (row["chain"], row["delegate"])
            if k not in seen:
                seen.add(k); w.writerow(k)
print(f"{len(seen)} distinct (chain, delegate) pairs")
PY
$VENV/bin/python -m collect.fetch_code --index $DV/data/type4/delegates_index.csv --out $DV/data/code \
  --cache $DV/cache/rpc.sqlite --rate 10
