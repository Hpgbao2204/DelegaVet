#!/bin/bash
#SBATCH --job-name=dv_v4_retry
#SBATCH --output=/datastore/%u/delegavet/logs/v4_retry_%j.out
#SBATCH --error=/datastore/%u/delegavet/logs/v4_retry_%j.err
#SBATCH --account=uit
#SBATCH --partition=normal
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=8
#SBATCH --mem=60G
#SBATCH --time=02:00:00
#SBATCH --gres=gpu:2g.35gb:1
# Every code whose client timed out or failed in the unified run, again with 900 s instead of 120 s and four
# at a time. Results go to retry/; the merged verdicts are not changed here.
set -uo pipefail
source /datastore/$USER/delegavet/code/hpc/env.sh
set -a; source $DV/.env; set +a
module load boost/1.81.0
R=${DV_RUN_ROOT:?}; mkdir -p $R/retry; cd ${DV_CODE_SNAPSHOT:?}
L=$(mktemp -d /tmp/dv_v4.XXXXXX) || exit 1
trap 'rm -rf "${L:?}"' EXIT
rc=0
for c in 10 42161 8453 1 56; do
  mkdir -p $L/$c/hex $L/$c/work
  $VENV/bin/python - $R/chain_$c/results_code.jsonl $DV/data/chains/$c/code/hex $L/$c/hex <<'PY'
import json, os, sys
for x in open(sys.argv[1]):
    r = json.loads(x)
    if str((r.get("reasons") or [""])[0]).startswith("client error"):
        os.symlink(f"{sys.argv[2]}/{r['name']}.hex", f"{sys.argv[3]}/{r['name']}.hex")
PY
  n=$(ls $L/$c/hex | wc -l); [ $n = 0 ] && continue
  # exit code 1 only says that more than 5% of the clients failed; the results are read either way
  $VENV/bin/python -m pipeline.run_batch --hex-dir $L/$c/hex --out $L/$c/results.jsonl --work $L/$c/work \
    --gigahorse $GIGAHORSE_DIR --jobs 4 --timeout 900 --chain $c --rpc-cache $DV/cache/rpc.sqlite
  [ "$(wc -l < $L/$c/results.jsonl)" = $n ] && cp $L/$c/results.jsonl $R/retry/chain_$c.jsonl || rc=1
  echo "chain $c: $n codes rerun"
done
exit $rc
