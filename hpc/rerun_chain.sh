#!/bin/bash -l
# Re-analyse one chain whose data is already prepared, on the current code (pinned by a snapshot):
# shards -> merge -> rq4 (labels, scan, audit, operator E2, Coinbase impl) -> E2 on real code.
# Results of the previous run are kept under runs/chain_<c>/prev_<commit>/ (nothing is deleted).
# Usage: rerun_chain.sh <chain>
set -euo pipefail
C=${1:?chain}
D=/datastore/$USER/delegavet
SNAP=${DV_SNAPSHOT:-$(bash $D/code/hpc/snapshot.sh)}
RUN=$D/runs/chain_$C; HEX=$D/data/chains/$C/code/hex
if [ -f $RUN/results.jsonl ]; then
  old=$(head -c 2000 $RUN/results.jsonl | grep -o '"commit": "[0-9a-f]*"' | head -1 | cut -d'"' -f4)
  P=$RUN/prev_${old:-unknown}; mkdir -p $P
  for f in results.jsonl audit.csv audit.sample.json e2_operator.jsonl coinbase_impl.json; do
    [ -f $RUN/$f ] && mv $RUN/$f $P/
  done
  for d in rq4 e2_real rq3; do [ -d $RUN/$d ] && mv $RUN/$d $P/; done
  for s in $RUN/shard_*; do [ -f $s/results.jsonl ] && mv $s/results.jsonl $P/$(basename $s).results.jsonl; done
fi
S=${DV_SHARDS:-8}; half=$(( S / 2 ))
E="ALL,DV_SHARDS=$S,DV_HEX=$HEX,DV_RUN_DIR=$RUN,DV_CHAIN=$C,DV_CODE_SNAPSHOT=$SNAP,DV_GH_FLAGS=--rerun_clients"
cd $SNAP
L=$(sbatch --parsable -p normal --gres=gpu:2g.35gb:1 -c 8 --mem=60G --array=0-$((half - 1))%3 --export=$E hpc/job_analyze_shard.sbatch)
N=$(sbatch --parsable -p normal --gres=gpu:2g.35gb:1 -c 8 --mem=60G --array=$half-$((S - 1))%5 --export=$E hpc/job_analyze_shard.sbatch)
M=$(sbatch --parsable --dependency=afterany:$L:$N --export=ALL,DV_RUN_DIR=$RUN,DV_CODE_SNAPSHOT=$SNAP hpc/job_merge.sbatch)
Q=$(sbatch --parsable --dependency=afterok:$M --export=ALL,DV_CHAIN=$C,DV_CODE_SNAPSHOT=$SNAP hpc/job_rq4.sbatch)
X=$(sbatch --parsable --dependency=afterok:$Q --export=ALL,DV_CHAIN=$C,DV_CODE_SNAPSHOT=${DV_E2_SNAPSHOT:-$SNAP} hpc/job_e2_real.sbatch)  # E2 harness may be newer than the client
R3=$(sbatch --parsable --dependency=afterok:$M --export=ALL,DV_CHAIN=$C,DV_CODE_SNAPSHOT=$SNAP hpc/job_rq3.sbatch)
echo "chain $C on $(basename $SNAP): shards=$L,$N merge=$M rq4=$Q e2_real=$X rq3=$R3"
