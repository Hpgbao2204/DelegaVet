#!/bin/bash
#SBATCH --job-name=dv_review
#SBATCH --output=/datastore/%u/delegavet/logs/review_%A_%a.out
#SBATCH --error=/datastore/%u/delegavet/logs/review_%A_%a.err
#SBATCH --account=uit
#SBATCH --partition=small
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=4
#SBATCH --mem=16G
#SBATCH --time=04:00:00
#SBATCH --gres=gpu:1g.18gb:1
# One review experiment (E2 for ERC-1271, relay E2, trace replay, ...): python -m $DV_MOD $DV_ARGS, run
# from a pinned snapshot. In an array, $TASK is the array index (DV_ARGS may contain the literal TASK).
set -uo pipefail
source /datastore/$USER/delegavet/code/hpc/env.sh
set -a; source $DV/.env; set +a   # RPC for constant addresses; values are never printed
module load boost/1.81.0 2>/dev/null
cd ${DV_CODE_SNAPSHOT:-$DV_CODE}
ARGS=${DV_ARGS//TASK/${SLURM_ARRAY_TASK_ID:-0}}
$VENV/bin/python -m $DV_MOD $ARGS
