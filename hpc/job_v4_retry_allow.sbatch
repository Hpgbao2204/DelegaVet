#!/bin/bash
#SBATCH --job-name=dv_v4_newal
#SBATCH --output=/datastore/%u/delegavet/logs/v4_newal_%j.out
#SBATCH --error=/datastore/%u/delegavet/logs/v4_newal_%j.err
#SBATCH --account=uit
#SBATCH --partition=normal
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=8
#SBATCH --mem=60G
#SBATCH --time=01:30:00
#SBATCH --gres=gpu:2g.35gb:1
# The codes that only the longer client limit (job_v4_retry) allows had no replay and no E2 run. Decompile them
# again with that limit, keep the graphs, and run both checks with the settings of the unified run.
set -uo pipefail
source /datastore/$USER/delegavet/code/hpc/env.sh
set -a; source $DV/.env; set +a
module load boost/1.81.0
R=${DV_RUN_ROOT:?}; cd ${DV_CODE_SNAPSHOT:?}; export PYTHONPATH=$PWD
L=$(mktemp -d /tmp/dv_v4.XXXXXX) || exit 1
trap 'rm -rf "${L:?}"' EXIT
rc=0
for f in $R/retry/chain_*.jsonl; do
  c=$(basename $f .jsonl); c=${c#chain_}; W=$L/$c; HEX=$DV/data/chains/$c/code/hex; mkdir -p $W/hex $W/work $W/e2
  $VENV/bin/python - $f $HEX $W <<'PY'
import json, os, sys
f, src, w = sys.argv[1:]
rows = [r for r in map(json.loads, open(f)) if r["verdict"] == "allow"]
for r in rows:
    os.symlink(f"{src}/{r['name']}.hex", f"{w}/hex/{r['name']}.hex")
open(f"{w}/allow.jsonl", "w").write("".join(json.dumps(r) + "\n" for r in rows))
open(f"{w}/names.txt", "w").write("".join(r["name"] + "\n" for r in rows))
PY
  n=$(wc -l < $W/names.txt); [ $n = 0 ] && continue
  $VENV/bin/python -m pipeline.run_batch --hex-dir $W/hex --out $W/results.jsonl --work $W/work --gigahorse $GIGAHORSE_DIR \
    --jobs 4 --timeout 900 --chain $c --rpc-cache $DV/cache/rpc.sqlite > $W/log 2>&1
  [ "$(grep -c '"verdict": "allow"' $W/results.jsonl)" = $n ] || { echo "chain $c: the verdicts differ from the first rerun" >&2; tail -3 $W/log >&2; rc=1; continue; }
  $VENV/bin/python -m pipeline.prune_work $W/work; rm -rf $W/work/ghcache
  tar -C $W -cf - work | zstd -q -3 > $R/retry/work_$c.tar.zst
  $VENV/bin/python $R/tools/experiments/m5_causes.py --chain $c --graphs $W/work --names $W/names.txt --hex-dir $HEX \
    --out $R/m5_causes/$c.retry.jsonl || rc=1
  $VENV/bin/python -m experiments.e2_real --chain $c --results $W/allow.jsonl --audit $R/chain_$c/audit.csv --hex-dir $HEX --out $W/e2 \
    --entrypoints $DV/data/entrypoints --rpc-cache $L/e2.sqlite --calls 20000 --block-calls 2000 --block-sample 0 || rc=1
  $VENV/bin/python -m experiments.e2_1271 --chain $c --names $W/names.txt --hex-dir $HEX --rpc-cache $L/e2.sqlite \
    --out $R/chain_$c/e2_1271/e2_1271.retry.jsonl || rc=1
  [ "$(wc -l < $W/e2/e2_real.0.jsonl)" = $n ] && cp $W/e2/e2_real.0.jsonl $R/chain_$c/e2_real/e2_real.retry.jsonl || rc=1
  echo "chain $c: $n codes, $(grep -c '"effects": \[\]' $R/chain_$c/e2_real/e2_real.retry.jsonl) without an effect"
done
exit $rc
