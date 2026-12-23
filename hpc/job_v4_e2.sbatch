#!/bin/bash
#SBATCH --job-name=dv_v4_e2
#SBATCH --output=/datastore/%u/delegavet/logs/v4_e2_%A_%a.out
#SBATCH --error=/datastore/%u/delegavet/logs/v4_e2_%A_%a.err
#SBATCH --account=uit
#SBATCH --partition=normal
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=8
#SBATCH --mem=48G
#SBATCH --time=06:00:00
#SBATCH --gres=gpu:2g.35gb:1
# E2 on the unified run, one array task per chain with four workers: every code the analysis allows (20,000
# random calls; results_code.jsonl, so the codes the M5 rule moves to UNDECIDED are tested as well) and the
# sample of BLOCK codes (guided, then 2,000 random calls); then the ERC-1271 queries on the allowed codes.
set -uo pipefail
source /datastore/$USER/delegavet/code/hpc/env.sh
set -a; source $DV/.env; set +a
cd ${DV_CODE_SNAPSHOT:?}
CH=(10 42161 8453 1 56); P=4; C=${CH[$SLURM_ARRAY_TASK_ID]}
RUN=${DV_RUN_ROOT:?}/chain_$C; HEX=$DV/data/chains/$C/code/hex; mkdir -p $RUN/e2_real $RUN/e2_1271
L=$(mktemp -d /tmp/dv_v4.XXXXXX) || exit 1
trap 'rm -rf "${L:?}"' EXIT
worker() {
  local K=$1
  $VENV/bin/python -m experiments.e2_real --chain $C --results $RUN/results_code.jsonl --audit $RUN/audit.csv --hex-dir $HEX \
    --out $RUN/e2_real --entrypoints $DV/data/entrypoints --rpc-cache $L/e2.$K.sqlite --calls 20000 --block-calls 2000 \
    --block-sample 100 --shard $K --shards $P || return 1
  $VENV/bin/python - $RUN/results_code.jsonl $L/allow.$K.txt $K $P <<'PY' || return 1
import json, sys
res, out, k, p = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
names = sorted(r["name"] for r in map(json.loads, filter(str.strip, open(res))) if r["verdict"] == "allow")
open(out, "w").write("".join(n + "\n" for n in names[k::p]))
PY
  $VENV/bin/python -m experiments.e2_1271 --chain $C --names $L/allow.$K.txt --hex-dir $HEX --rpc-cache $L/e2.$K.sqlite \
    --out $RUN/e2_1271/e2_1271.$K.jsonl
}
pids=(); for K in $(seq 0 $((P - 1))); do worker $K & pids+=($!); sleep 5; done
rc=0; for p in "${pids[@]}"; do wait $p || rc=1; done
[ $rc = 0 ] && $VENV/bin/python -m experiments.e2_real --chain $C --results $RUN/results_code.jsonl --audit $RUN/audit.csv \
  --hex-dir $HEX --out $RUN/e2_real --calls 20000 --block-calls 2000 --summarize
exit $rc
