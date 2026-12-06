#!/bin/bash
#SBATCH --job-name=dv_e2tri
#SBATCH --output=/datastore/%u/delegavet/logs/e2tri_%j.out
#SBATCH --error=/datastore/%u/delegavet/logs/e2tri_%j.err
#SBATCH --account=uit
#SBATCH --partition=small
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=4
#SBATCH --mem=16G
#SBATCH --time=12:00:00
#SBATCH --gres=gpu:1g.18gb:1
# Classify why E2 did not confirm the sampled BLOCK codes of a chain run (traces of the guided calls).
set -uo pipefail
source /datastore/$USER/delegavet/code/hpc/env.sh
cd ${DV_CODE_SNAPSHOT:-$DV_CODE}
C=${DV_CHAIN:?set DV_CHAIN}
$VENV/bin/python -m experiments.e2_triage --chain $C --run $DV/runs/chain_$C --hex-dir $DV/data/chains/$C/code/hex \
  --out $DV/runs/chain_$C/e2_triage --entrypoints $DV/data/entrypoints --anvil ${ANVIL:-$HOME/.foundry/bin/anvil}
