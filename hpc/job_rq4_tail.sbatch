#!/bin/bash
#SBATCH --job-name=dv_rq4tail
#SBATCH --output=/datastore/%u/delegavet/logs/rq4tail_%j.out
#SBATCH --error=/datastore/%u/delegavet/logs/rq4tail_%j.err
#SBATCH --account=uit
#SBATCH --partition=normal
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=8
#SBATCH --mem=48G
#SBATCH --time=2-00:00:00
#SBATCH --gres=gpu:2g.35gb:1
# The slow tail of job_rq4 for large chains (operator E2 over every BLOCK code, Coinbase impl counts),
# when job_rq4 hit its time limit after the scan, audit and annotation sample were written.
set -uo pipefail
source /datastore/$USER/delegavet/code/hpc/env.sh
set -a; source $DV/.env; set +a
cd ${DV_CODE_SNAPSHOT:-$DV_CODE}
C=${DV_CHAIN:?set DV_CHAIN}
CD=$DV/data/chains/$C; RUN=$DV/runs/chain_$C
$VENV/bin/python -m experiments.coinbase_impl --chain $C --auths $CD/auths.parquet --out $RUN/coinbase_impl.json
$VENV/bin/python -m experiments.e2_operator --results $RUN/results.jsonl --hex-dir $CD/code/hex --chain $C --out $RUN/e2_operator.jsonl
