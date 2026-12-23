#!/bin/bash
#SBATCH --job-name=dv_rev2stats
#SBATCH --output=/datastore/%u/delegavet/logs/rev2stats_%A_%a.out
#SBATCH --error=/datastore/%u/delegavet/logs/rev2stats_%A_%a.err
#SBATCH --account=uit
#SBATCH --partition=small
#SBATCH --exclude=h200node02
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=4
#SBATCH --mem=48G
#SBATCH --time=00:50:00
#SBATCH --gres=gpu:1g.18gb:1
# Pair, account and tuple counts of experiments.review2, one array task per chain (read-only on the data).
# DV_RESULTS: pattern of the results file with CHAIN for the chain id; DV_OUT: output prefix.
set -uo pipefail
source /datastore/$USER/delegavet/code/hpc/env.sh
cd ${DV_TOOLS:?}
CH=(10 42161 8453 1 56); C=${CH[$SLURM_ARRAY_TASK_ID]}
T=$(mktemp -d /tmp/dv_stats.XXXXXX); trap 'rm -rf "$T"' EXIT
df -h /tmp | tail -1
CD=$DV/data/chains/$C
$VENV/bin/python experiments/review2.py pairs --chain $C --auths $CD/auths.parquet --delegates $CD/code/delegates.csv \
  --results ${DV_RESULTS//CHAIN/$C} --tmp $T --out ${DV_OUT:?}pairs_$C.json || exit 1
[ -n "${DV_SKIP_TUPLES:-}" ] || $VENV/bin/python experiments/review2.py tuples --chain $C --auths $CD/auths.parquet \
  --tmp $T --out ${DV_OUT}tuples_$C.json
