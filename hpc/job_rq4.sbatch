#!/bin/bash
#SBATCH --job-name=dv_rq4
#SBATCH --output=/datastore/%u/delegavet/logs/rq4_%j.out
#SBATCH --error=/datastore/%u/delegavet/logs/rq4_%j.err
#SBATCH --account=uit
#SBATCH --partition=normal
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=8
#SBATCH --mem=48G
#SBATCH --time=06:00:00
#SBATCH --gres=gpu:2g.35gb:1
# One chain after its merge: propagate labels to codes, RQ4 scan, and the annotation sample.
set -uo pipefail
source /datastore/$USER/delegavet/code/hpc/env.sh
set -a; source $DV/.env; set +a
cd ${DV_CODE_SNAPSHOT:-$DV_CODE}   # a run pins the code it was submitted with
C=${DV_CHAIN:?set DV_CHAIN}
CD=$DV/data/chains/$C; RUN=$DV/runs/chain_$C; L=$DV/data/labels
$VENV/bin/python -m collect.labels --propagate --labels $L/labels.csv --delegates $CD/code/delegates.csv \
  --chain $C --rpc-cache $DV/cache/rpc.sqlite --out $L/labels_by_code_$C.csv
$VENV/bin/python -m experiments.rq4 --chain $C --chain-dir $CD --results $RUN/results.jsonl \
  --labels $L/labels_by_code_$C.csv --out $RUN/rq4 --other-chains $(for c in 1 10 56 8453 42161; do [ $c = $C ] || printf "%s " $c; done)
$VENV/bin/python -m collect.annotation_sample sample --results $RUN/results.jsonl --delegates $CD/code/delegates.csv \
  --labels $L/labels_by_code_$C.csv --out $L/annotation_sample_$C.csv --n ${DV_ANNOT_N:-60}
$VENV/bin/python -m experiments.audit_block --run $RUN --out $RUN/audit.csv
$VENV/bin/python -m experiments.e2_operator --results $RUN/results.jsonl --hex-dir $CD/code/hex --chain $C --out $RUN/e2_operator.jsonl
$VENV/bin/python -m experiments.coinbase_impl --chain $C --auths $CD/auths.parquet --out $RUN/coinbase_impl.json
