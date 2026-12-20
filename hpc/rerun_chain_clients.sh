#!/bin/bash -l
# Re-run the analysis client of one chain from its decompile cache (--rerun_clients, no decompilation) on
# the current code, then merge and the RQ3 ablation, into runs/<tag>/chain_<c>. The shards' work
# directories are symlinks to those of runs/chain_<c> (the cache); nothing in runs/chain_<c> is moved
# (renames on /datastore can hang). Shards run on the small partition (48G, smallest slice), 4 h each.
# Usage: rerun_chain_clients.sh <tag> <chain>
set -euo pipefail
TAG=${1:?tag}; C=${2:?chain}
D=/datastore/$USER/delegavet
SNAP=${DV_SNAPSHOT:-$(bash $D/code/hpc/snapshot.sh)}
SRC=$D/runs/chain_$C; RUN=$D/runs/$TAG/chain_$C; HEX=$D/data/chains/$C/code/hex
S=$(ls -d $SRC/shard_* | wc -l)
for i in $(seq 0 $((S - 1))); do
  mkdir -p $RUN/shard_$i
  [ -e $RUN/shard_$i/work ] || ln -s $SRC/shard_$i/work $RUN/shard_$i/work
done
E="ALL,DV_SHARDS=$S,DV_HEX=$HEX,DV_RUN_DIR=$RUN,DV_CHAIN=$C,DV_CODE_SNAPSHOT=$SNAP,DV_GH_FLAGS=--rerun_clients"
cd $SNAP
L=$(sbatch --parsable -p small --gres=gpu:1g.18gb:1 -c 8 --mem=48G --time=04:00:00 --array=0-$((S - 1)) \
     --job-name=dv_v33_$C --export=$E hpc/job_analyze_shard.sbatch)
M=$(sbatch --parsable --dependency=afterok:$L --export=ALL,DV_RUN_DIR=$RUN,DV_CODE_SNAPSHOT=$SNAP hpc/job_merge.sbatch)
A="--run $RUN --labels $D/data/labels/labels_by_code_$C.csv --out $RUN/rq3 --jobs 8"
R3=$(sbatch --parsable --dependency=afterok:$M -c 8 --mem=48G --job-name=dv_rq3_$C \
     --export=ALL,DV_CODE_SNAPSHOT=$SNAP,DV_MOD=experiments.rq3,DV_ARGS="$A" hpc/job_review.sbatch)
echo "chain $C on $(basename $SNAP): shards=$L merge=$M rq3=$R3"
