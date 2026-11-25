#!/bin/bash
#SBATCH --job-name=dv_type4
#SBATCH --output=/datastore/%u/delegavet/logs/type4_%j.out
#SBATCH --error=/datastore/%u/delegavet/logs/type4_%j.err
#SBATCH --account=uit
#SBATCH --partition=small
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=4
#SBATCH --mem=32G
#SBATCH --time=2-00:00:00
#SBATCH --gres=gpu:1g.18gb:1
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
export_chain() {  # retries a chain until it finishes; the exporter resumes from its checkpoint
  local chain=$1 end=$2
  for attempt in $(seq 1 30); do
    $VENV/bin/python -m collect.hypersync_type4 --chain $chain --from-block ${START[$chain]}       --to-block $((end + 1)) --out $OUT/auths_$chain.csv >> $OUT/export_$chain.log 2>&1
    tail -1 $OUT/export_$chain.log | grep -q '^done:' && { date > $OUT/auths_$chain.csv.done; return 0; }
    echo "chain $chain attempt $attempt failed, retrying" >> $OUT/export_$chain.log
    sleep 30
  done
  return 1
}
for chain in ${DV_CHAINS:-1 56 8453 42161 10}; do
  [ -e $OUT/auths_$chain.csv.done ] && { echo "chain $chain already exported"; continue; }
  END=$($VENV/bin/python -m collect.block_at $chain $CUTOFF)
  echo "chain $chain: blocks ${START[$chain]}..$END (cut-off $CUTOFF)"
  export_chain $chain $END &
done
wait
missing=0
for chain in ${DV_CHAINS:-1 56 8453 42161 10}; do
  if [ -e $OUT/auths_$chain.csv.done ]; then tail -1 $OUT/export_$chain.log; else echo "chain $chain NOT exported"; missing=1; fi
done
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
