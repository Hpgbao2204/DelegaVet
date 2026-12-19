#!/bin/bash
#SBATCH --job-name=dv_reanalyze
#SBATCH --output=/datastore/%u/delegavet/logs/reanalyze_%j.out
#SBATCH --error=/datastore/%u/delegavet/logs/reanalyze_%j.err
#SBATCH --account=uit
#SBATCH --partition=small
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=4
#SBATCH --mem=16G
#SBATCH --time=04:00:00
#SBATCH --gres=gpu:1g.18gb:1
# Analysis only (no decompilation) of every shard of runs/$DV_TAG with the snapshot's Python code, into
# results_$DV_OUT.jsonl next to each shard's results.jsonl. Used when only the Python analysis changed.
set -uo pipefail
source /datastore/$USER/delegavet/code/hpc/env.sh
set -a; source $DV/.env; set +a   # RPC for constant addresses; values are never printed
cd ${DV_CODE_SNAPSHOT:-$DV_CODE}
for SH in $DV/runs/$DV_TAG/chain_*/shard_*; do
  C=$(basename $(dirname $SH)); C=${C#chain_}
  $VENV/bin/python -m pipeline.run_batch --hex-dir $SH/hex --out $SH/results_$DV_OUT.jsonl --work $SH/work \
    --skip-decompile --chain $C --rpc-cache $DV/cache/rpc.sqlite
  echo "$SH done"
done
