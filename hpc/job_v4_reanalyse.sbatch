#!/bin/bash
#SBATCH --job-name=dv_v4_reana
#SBATCH --output=/datastore/%u/delegavet/logs/v4_reana_%j.out
#SBATCH --error=/datastore/%u/delegavet/logs/v4_reana_%j.err
#SBATCH --account=uit
#SBATCH --partition=normal
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=8
#SBATCH --mem=60G
#SBATCH --time=01:30:00
#SBATCH --gres=gpu:2g.35gb:1
# The Python analysis of DV_CODE_SNAPSHOT on the graphs of the unified run (the shards' archives, no
# decompilation), into DV_OUT/chain_<c>/shard_<i>.jsonl, and the comparison with the verdicts of the run.
# DV_RUN_ROOT is only read.
set -uo pipefail
source /datastore/$USER/delegavet/code/hpc/env.sh
set -a; source $DV/.env; set +a
R=${DV_RUN_ROOT:?}; O=${DV_OUT:?}; cd ${DV_CODE_SNAPSHOT:?}
L=$(mktemp -d /tmp/dv_v4.XXXXXX) || exit 1
trap 'rm -rf "${L:?}"' EXIT
export L O R DV VENV
one() {
  local s=$1 c=$2 i=$3 W=$L/$2.$3 T=$O/chain_$2/shard_$3.jsonl
  [ -s $T ] && return 0
  mkdir -p $W/hex $O/chain_$c; zstd -dc $s/work.tar.zst | tar -xf - -C $W || return 1
  $VENV/bin/python - $s/results.jsonl $DV/data/chains/$c/code/hex $W/hex <<'PY'
import json, os, sys
for x in open(sys.argv[1]):
    n = json.loads(x)["name"]
    os.symlink(f"{sys.argv[2]}/{n}.hex", f"{sys.argv[3]}/{n}.hex")
PY
  [ -s $W/work/results.json ] || { echo "$c/$i: no Gigahorse status in the archive" >&2; return 1; }
  # exit code 1 only says that more than 5% of the clients failed
  $VENV/bin/python -m pipeline.run_batch --skip-decompile --hex-dir $W/hex --out $W/results.jsonl --work $W/work \
    --chain $c --rpc-cache $DV/cache/rpc.sqlite > $W/log 2>&1
  [ "$(wc -l < $W/results.jsonl)" = "$(wc -l < $s/results.jsonl)" ] && cp $W/results.jsonl $T || { tail -3 $W/log >&2; return 1; }
  rm -rf "${L:?}/$c.$i"; echo "chain $c shard $i $(date +%T)"
}
export -f one
ls -d $R/chain_*/shard_* | sed -E 's#(.*/chain_([0-9]+)/shard_([0-9]+))$#\1 \2 \3#' | xargs -P 8 -L 1 bash -c 'one $0 $1 $2' || { echo "a shard failed" >&2; exit 1; }
$VENV/bin/python $R/tools/experiments/v4_reanalyse.py --root $R --new $O --labels $DV/data/labels --out $O/compare.json
