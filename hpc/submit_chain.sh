#!/bin/bash -l
# Per-chain pipeline: prep (aggregate + code download) then analysis shards then merge.
# Usage: submit_chain.sh <chain> [dependency job id]   (shards: DV_SHARDS, default 8)
set -euo pipefail
C=${1:?chain}; DEP=${2:-}
cd /datastore/$USER/delegavet/code
S=${DV_SHARDS:-8}
D=""; [ -n "$DEP" ] && D="--dependency=afterok:$DEP"
P=$(sbatch --parsable $D --export=ALL,DV_CHAIN=$C hpc/job_chain_prep.sbatch)
RUN=/datastore/$USER/delegavet/runs/chain_$C
HEX=/datastore/$USER/delegavet/data/chains/$C/code/hex
half=$(( S / 2 ))
L=$(sbatch --parsable --dependency=afterok:$P -p large  --gres=gpu:3g.71gb:1 -c 16 --mem=120G --array=0-$((half - 1))%3 \
     --export=ALL,DV_SHARDS=$S,DV_HEX=$HEX,DV_RUN_DIR=$RUN,DV_CHAIN=$C hpc/job_analyze_shard.sbatch)
N=$(sbatch --parsable --dependency=afterok:$P -p normal --gres=gpu:2g.35gb:1 -c 8 --mem=60G --array=$half-$((S - 1))%5 \
     --export=ALL,DV_SHARDS=$S,DV_HEX=$HEX,DV_RUN_DIR=$RUN,DV_CHAIN=$C hpc/job_analyze_shard.sbatch)
M=$(sbatch --parsable --dependency=afterany:$L:$N --export=ALL,DV_RUN_DIR=$RUN hpc/job_merge.sbatch)
echo "chain $C: prep=$P shards large=$L normal=$N merge=$M"
