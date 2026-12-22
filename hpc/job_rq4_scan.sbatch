#!/bin/bash
#SBATCH --job-name=dv_rq4scan
#SBATCH --output=/datastore/%u/delegavet/logs/rq4scan_%j.out
#SBATCH --error=/datastore/%u/delegavet/logs/rq4scan_%j.err
#SBATCH --account=uit
#SBATCH --partition=small
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=4
#SBATCH --mem=48G
#SBATCH --time=04:00:00
#SBATCH --gres=gpu:1g.18gb:1
# The verdict-dependent part of job_rq4 (RQ4 scan and BLOCK audit) for a run in DV_RUN_DIR; the labels,
# the annotation sample, the operator E2 and the Coinbase scan do not depend on the verdicts and are reused.
set -uo pipefail
source /datastore/$USER/delegavet/code/hpc/env.sh
set -a; source $DV/.env; set +a
cd ${DV_CODE_SNAPSHOT:-$DV_CODE}
C=${DV_CHAIN:?set DV_CHAIN}
CD=$DV/data/chains/$C; RUN=${DV_RUN_DIR:?set DV_RUN_DIR}; L=$DV/data/labels
$VENV/bin/python -m experiments.rq4 --chain $C --chain-dir $CD --results $RUN/results.jsonl \
  --labels $L/labels_by_code_$C.csv --out $RUN/rq4 --other-chains $(for c in 1 10 56 8453 42161; do [ $c = $C ] || printf "%s " $c; done)
if [ "${DV_AUDIT:-1}" = 1 ]; then $VENV/bin/python -m experiments.audit_block --run $RUN --out $RUN/audit.csv; fi
