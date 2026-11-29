#!/bin/bash
#SBATCH --job-name=dv_e2real
#SBATCH --output=/datastore/%u/delegavet/logs/e2real_%A_%a.out
#SBATCH --error=/datastore/%u/delegavet/logs/e2real_%A_%a.err
#SBATCH --account=uit
#SBATCH --partition=small
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=4
#SBATCH --mem=16G
#SBATCH --time=06:00:00
#SBATCH --gres=gpu:1g.18gb:1
#SBATCH --array=0-7
# E2 on real code of one chain (RQ2): all ALLOW codes and a stratified sample of BLOCK codes, split over
# the array tasks. Afterwards: python -m experiments.e2_real ... --summarize
set -uo pipefail
source /datastore/$USER/delegavet/code/hpc/env.sh
set -a; source $DV/.env; set +a
cd ${DV_CODE_SNAPSHOT:-$DV_CODE}
C=${DV_CHAIN:?set DV_CHAIN}
CD=$DV/data/chains/$C; RUN=$DV/runs/chain_$C
$VENV/bin/python -m experiments.e2_real --chain $C --results $RUN/results.jsonl --audit $RUN/audit.csv \
  --hex-dir $CD/code/hex --out ${DV_E2_OUT:-$RUN/e2_real} --entrypoints $DV/data/entrypoints --rpc-cache $DV/cache/e2real_${C}_${SLURM_ARRAY_TASK_ID}.sqlite \
  --calls ${DV_E2_CALLS:-20000} --block-calls ${DV_E2_BLOCK_CALLS:-2000} --block-sample ${DV_E2_BLOCK_N:-100} \
  --shard $SLURM_ARRAY_TASK_ID --shards ${SLURM_ARRAY_TASK_COUNT:-8}
