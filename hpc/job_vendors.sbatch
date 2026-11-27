#!/bin/bash
#SBATCH --job-name=dv_vendors
#SBATCH --output=/datastore/%u/delegavet/logs/vendors_%j.out
#SBATCH --error=/datastore/%u/delegavet/logs/vendors_%j.err
#SBATCH --account=uit
#SBATCH --partition=normal
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=8
#SBATCH --mem=60G
#SBATCH --time=03:00:00
#SBATCH --gres=gpu:2g.35gb:1
# Vendor delegates under both analysis modes (decides the path-set change in the paper).
source /datastore/$USER/delegavet/code/hpc/env.sh
set -a; source $DV/.env; set +a
module load boost/1.81.0
cd $DV_CODE
export GIGAHORSE_DIR
$VENV/bin/python -m experiments.vendor_check --chain ${DV_CHAIN:-1} --out $DV/runs/vendors \
  --auths $DV/data/chains/10/auths.parquet --impl-chain 10
$VENV/bin/python -m pipeline.prune_work $DV/runs/vendors/results.work
