#!/bin/bash
#SBATCH --job-name=dv_v4_m5
#SBATCH --output=/datastore/%u/delegavet/logs/v4_m5_%j.out
#SBATCH --error=/datastore/%u/delegavet/logs/v4_m5_%j.err
#SBATCH --account=uit
#SBATCH --partition=normal
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=8
#SBATCH --mem=60G
#SBATCH --time=01:00:00
#SBATCH --gres=gpu:2g.35gb:1
# Causes of the executed edges that the replay misses (experiments/m5_causes.py), on every code that the
# analysis allows in the unified run. The graphs come from the shards' archives.
set -uo pipefail
source /datastore/$USER/delegavet/code/hpc/env.sh
set -a; source $DV/.env; set +a
R=${DV_RUN_ROOT:?}; mkdir -p $R/m5_causes; cd ${DV_CODE_SNAPSHOT:?}; export PYTHONPATH=$PWD
L=$(mktemp -d /tmp/dv_v4.XXXXXX) || exit 1
trap 'rm -rf "${L:?}"' EXIT
extract() {  # chain shard-folder
  local s=$2 l=$L/list.$1.$(basename $2)
  $VENV/bin/python - $s/results.jsonl > $l <<'PY'
import json, sys
for x in open(sys.argv[1]):
    r = json.loads(x)
    if r["verdict"] == "allow":
        for f in ("TAC_Block", "TAC_Op", "DV_Edge", "DV_LocalEdge", "DV_Call", "DV_Exit", "DV_Entry"):
            print(f"work/{r['name']}/out/{f}.csv")
PY
  [ -s $l ] || return 0
  mkdir -p $L/$1; zstd -dc $s/work.tar.zst | tar -xf - -C $L/$1 -T $l
}
export -f extract; export L VENV
ls -d $R/chain_*/shard_* | sed -E 's#.*/chain_([0-9]+)/.*#\1 &#' | xargs -P 6 -L 1 bash -c 'extract $0 $1' || echo "an archive lacks a file" >&2
rc=0
for c in 10 42161 8453 1 56; do
  ls $L/$c/work > $L/names.$c; pids=()
  for k in 0 1 2 3 4 5; do
    $VENV/bin/python $R/tools/experiments/m5_causes.py --chain $c --graphs $L/$c/work --names $L/names.$c \
      --hex-dir $DV/data/chains/$c/code/hex --out $R/m5_causes/$c.$k.jsonl --shard $k --shards 6 & pids+=($!); sleep 2
  done
  for p in "${pids[@]}"; do wait $p || rc=1; done
  echo "chain $c: $(wc -l < $L/names.$c) codes, $(cat $R/m5_causes/$c.?.jsonl | wc -l) replayed"
done
exit $rc
