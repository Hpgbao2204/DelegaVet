#!/bin/bash
#SBATCH --job-name=dv_rq3
#SBATCH --output=/datastore/%u/delegavet/logs/rq3_%j.out
#SBATCH --error=/datastore/%u/delegavet/logs/rq3_%j.err
#SBATCH --account=uit
#SBATCH --partition=normal
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=8
#SBATCH --mem=60G
#SBATCH --time=12:00:00
#SBATCH --gres=gpu:2g.35gb:1
# RQ3 ablation of one chain run from its decompile cache (no decompilation, no RPC).
set -uo pipefail
source /datastore/$USER/delegavet/code/hpc/env.sh
cd ${DV_CODE_SNAPSHOT:-$DV_CODE}
C=${DV_CHAIN:?set DV_CHAIN}
$VENV/bin/python -m experiments.rq3 --run $DV/runs/chain_$C --labels $DV/data/labels/labels_by_code_$C.csv \
  --out $DV/runs/chain_$C/rq3 --jobs ${SLURM_CPUS_PER_TASK:-8}
