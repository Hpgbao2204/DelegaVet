#!/bin/bash
#SBATCH --job-name=dv_e2
#SBATCH --output=/datastore/%u/delegavet/logs/e2_%j.out
#SBATCH --error=/datastore/%u/delegavet/logs/e2_%j.err
#SBATCH --account=uit
#SBATCH --partition=small
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=4
#SBATCH --mem=16G
#SBATCH --time=06:00:00
#SBATCH --gres=gpu:1g.18gb:1
# E2 on the smoke suite: confirm block verdicts and try to refute allow verdicts on anvil.
set -uo pipefail
source /datastore/$USER/delegavet/code/hpc/env.sh
cd $DV_CODE
RUN=${DV_RUN:-$DV/runs/e2e_smoke}
$VENV/bin/python -m experiments.e2_confirm --results $RUN/results.jsonl --work $RUN/results.work \
  --hex-dir $RUN/hex --out $RUN/e2.jsonl --entrypoints $DV/data/entrypoints --calls ${DV_E2_CALLS:-2000} --block-calls ${DV_E2_BLOCK_CALLS:-2000}
