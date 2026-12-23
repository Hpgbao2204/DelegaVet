#!/bin/bash
#SBATCH --job-name=dv_v4_rq3
#SBATCH --output=/datastore/%u/delegavet/logs/v4_rq3_%A_%a.out
#SBATCH --error=/datastore/%u/delegavet/logs/v4_rq3_%A_%a.err
#SBATCH --account=uit
#SBATCH --partition=small
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=4
#SBATCH --mem=48G
#SBATCH --time=08:00:00
#SBATCH --gres=gpu:1g.18gb:1
# Every variant of delegavet.options.ABLATIONS on the shards of the unified run, from their archives.
# Array index k -> lines 2k+1 and 2k+2 of DV_PLAN ("chain shard shards"); a finished shard is skipped.
set -uo pipefail
source /datastore/$USER/delegavet/code/hpc/env.sh
cd ${DV_CODE_SNAPSHOT:?}
L=$(mktemp -d /tmp/dv_v4.XXXXXX) || exit 1
trap 'rm -rf "${L:?}"' EXIT
free=$(df --output=avail -BG /tmp | tail -1 | tr -dc 0-9)
[ "$free" -ge 20 ] || { echo "not enough space on /tmp" >&2; exit 1; }
one() {
  local C=$1 I=$2 O=${DV_RUN_ROOT:?}/chain_$1/shard_$2 W=$L/c$1_s$2
  [ -f $O/.done ] || { echo "chain $C shard $I is not finished" >&2; return 1; }
  [ -f $O/rq3/summary.json ] && { echo "chain $C shard $I already done"; return 0; }
  mkdir -p $W/run/shard_0
  zstd -dc $O/work.tar.zst | tar -xf - -C $W/run/shard_0 && cp $O/results.jsonl $W/run/shard_0/ || return 1
  $VENV/bin/python -m experiments.rq3 --run $W/run --labels $DV/data/labels/labels_by_code_$C.csv --out $W/rq3 \
    --jobs ${SLURM_CPUS_PER_TASK:-4} || return 1
  mkdir -p $O/rq3 && cp $W/rq3/verdicts.csv $O/rq3/ && cp $W/rq3/summary.json $O/rq3/ && echo "chain $C shard $I ablated"
}
rc=0
while read -r C I N; do one $C $I </dev/null || rc=1; done \
  < <(sed -n "$((2 * SLURM_ARRAY_TASK_ID + 1)),$((2 * SLURM_ARRAY_TASK_ID + 2))p" ${DV_PLAN:?})
exit $rc
