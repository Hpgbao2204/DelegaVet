#!/bin/bash -l
# Per-chain pipeline on a pinned code snapshot: prep (aggregate + code download) -> analysis shards ->
# merge -> rq4 (labels, scan, audit, operator E2, Coinbase impl) -> E2 on real code.
# Usage: submit_chain.sh <chain> [dependency job id]   (shards: DV_SHARDS, default 8)
set -euo pipefail
C=${1:?chain}; DEP=${2:-}
D=/datastore/$USER/delegavet
SNAP=${DV_SNAPSHOT:-$(bash $D/code/hpc/snapshot.sh)}
cd $SNAP
S=${DV_SHARDS:-8}
DP=""; [ -n "$DEP" ] && DP="--dependency=afterok:$DEP"
P=$(sbatch --parsable $DP --export=ALL,DV_CHAIN=$C,DV_CODE_SNAPSHOT=$SNAP hpc/job_chain_prep.sbatch)
RUN=$D/runs/chain_$C
HEX=$D/data/chains/$C/code/hex
half=$(( S / 2 ))
E="ALL,DV_SHARDS=$S,DV_HEX=$HEX,DV_RUN_DIR=$RUN,DV_CHAIN=$C,DV_CODE_SNAPSHOT=$SNAP"
L=$(sbatch --parsable --dependency=afterok:$P -p normal --gres=gpu:2g.35gb:1 -c 8 --mem=60G --array=0-$((half - 1))%3 \
     --export=$E hpc/job_analyze_shard.sbatch)
N=$(sbatch --parsable --dependency=afterok:$P -p normal --gres=gpu:2g.35gb:1 -c 8 --mem=60G --array=$half-$((S - 1))%5 \
     --export=$E hpc/job_analyze_shard.sbatch)
M=$(sbatch --parsable --dependency=afterany:$L:$N --export=ALL,DV_RUN_DIR=$RUN,DV_CODE_SNAPSHOT=$SNAP hpc/job_merge.sbatch)
Q=$(sbatch --parsable --dependency=afterok:$M --export=ALL,DV_CHAIN=$C,DV_CODE_SNAPSHOT=$SNAP hpc/job_rq4.sbatch)
X=none
[ -z "${DV_NO_E2:-}" ] && X=$(sbatch --parsable --dependency=afterok:$Q --export=ALL,DV_CHAIN=$C,DV_CODE_SNAPSHOT=${DV_E2_SNAPSHOT:-$SNAP} hpc/job_e2_real.sbatch)  # E2 harness may be newer than the client
R3=$(sbatch --parsable --dependency=afterok:$M --export=ALL,DV_CHAIN=$C,DV_CODE_SNAPSHOT=$SNAP hpc/job_rq3.sbatch)
echo "chain $C on $(basename $SNAP): prep=$P shards=$L,$N merge=$M rq4=$Q e2_real=$X rq3=$R3"
LAST_JOBS="$Q:$R3"; export LAST_JOBS
