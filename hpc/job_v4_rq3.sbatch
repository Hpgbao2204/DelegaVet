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
# Array index k -> the k-th group of DV_PER (2) lines of DV_PLAN ("chain shard shards"), DV_PAR (1) shards at a time.
# A finished shard is skipped; an unfinished one continues from chain_<c>/shard_<i>/rq3/partial.jsonl.
# DV_TOOLS: directory whose experiments/rq3.py is used in place of the snapshot's.
set -uo pipefail
source /datastore/$USER/delegavet/code/hpc/env.sh
cd ${DV_CODE_SNAPSHOT:?}
PAR=${DV_PAR:-1} PER=${DV_PER:-2}
RQ3="-m experiments.rq3"
[ -z "${DV_TOOLS:-}" ] || { RQ3=$DV_TOOLS/experiments/rq3.py; export PYTHONPATH=$PWD; }
L=$(mktemp -d /tmp/dv_v4.XXXXXX) || exit 1
trap 'rm -rf "${L:?}"' EXIT
free=$(df --output=avail -BG /tmp | tail -1 | tr -dc 0-9)
[ "$free" -ge 20 ] || { echo "not enough space on /tmp" >&2; exit 1; }
one() {
  local C=$1 I=$2 O=${DV_RUN_ROOT:?}/chain_$1/shard_$2 W=$L/c$1_s$2
  [ -f $O/.done ] || { echo "chain $C shard $I is not finished" >&2; return 1; }
  [ -f $O/rq3/summary.json ] && { echo "chain $C shard $I already done"; return 0; }
  mkdir -p $W/run/shard_0 $O/rq3
  zstd -dc $O/work.tar.zst | tar -xf - -C $W/run/shard_0 && cp $O/results.jsonl $W/run/shard_0/ || return 1
  $VENV/bin/python $RQ3 --run $W/run --labels $DV/data/labels/labels_by_code_$C.csv --out $W/rq3 \
    --jobs ${DV_JOBS:-${SLURM_CPUS_PER_TASK:-4}} --checkpoint $O/rq3/partial.jsonl || return 1
  cp $W/rq3/verdicts.csv $O/rq3/ && cp $W/rq3/summary.json $O/rq3/ && echo "chain $C shard $I ablated"
}
rc=0
while read -r C I N; do
  while [ "$(jobs -rp | wc -l)" -ge "$PAR" ]; do wait -n || rc=1; done
  one $C $I </dev/null &
done < <(sed -n "$((PER * SLURM_ARRAY_TASK_ID + 1)),$((PER * (SLURM_ARRAY_TASK_ID + 1)))p" ${DV_PLAN:?})
while [ -n "$(jobs -rp)" ]; do wait -n || rc=1; done
exit $rc
