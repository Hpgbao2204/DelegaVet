#!/bin/bash -l
# Re-run the analysis client of one chain from its decompile cache (--rerun_clients, no decompilation) on
# the current code, then merge and the RQ3 ablation. Unlike rerun_chain.sh it leaves rq4 and the E2
# results in place. The previous results.jsonl, shard results and rq3 go to runs/chain_<c>/prev_<commit>/.
# Shards run on the small partition (48G, the smallest slice), 4 h each.
# Usage: rerun_chain_clients.sh <chain>
set -euo pipefail
C=${1:?chain}
D=/datastore/$USER/delegavet
SNAP=${DV_SNAPSHOT:-$(bash $D/code/hpc/snapshot.sh)}
RUN=$D/runs/chain_$C; HEX=$D/data/chains/$C/code/hex
old=$(head -c 2000 $RUN/results.jsonl | grep -o '"commit": "[0-9a-f]*"' | head -1 | cut -d'"' -f4)
P=$RUN/prev_${old:-unknown}; mkdir -p $P
mv $RUN/results.jsonl $P/
[ -d $RUN/rq3 ] && mv $RUN/rq3 $P/
for s in $RUN/shard_*; do [ -f $s/results.jsonl ] && mv $s/results.jsonl $P/$(basename $s).results.jsonl; done
S=$(ls -d $RUN/shard_* | wc -l)
E="ALL,DV_SHARDS=$S,DV_HEX=$HEX,DV_RUN_DIR=$RUN,DV_CHAIN=$C,DV_CODE_SNAPSHOT=$SNAP,DV_GH_FLAGS=--rerun_clients"
cd $SNAP
L=$(sbatch --parsable -p small --gres=gpu:1g.18gb:1 -c 8 --mem=48G --time=04:00:00 --array=0-$((S - 1)) \
     --job-name=dv_v33_$C --export=$E hpc/job_analyze_shard.sbatch)
M=$(sbatch --parsable --dependency=afterok:$L --export=ALL,DV_RUN_DIR=$RUN,DV_CODE_SNAPSHOT=$SNAP hpc/job_merge.sbatch)
R3=$(sbatch --parsable --dependency=afterok:$M -p small --gres=gpu:1g.18gb:1 -c 8 --mem=48G --time=04:00:00 \
     --export=ALL,DV_CHAIN=$C,DV_CODE_SNAPSHOT=$SNAP hpc/job_rq3.sbatch)
echo "chain $C on $(basename $SNAP): shards=$L merge=$M rq3=$R3 (previous results in $P)"
