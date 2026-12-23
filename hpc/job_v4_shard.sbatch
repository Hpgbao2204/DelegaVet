#!/bin/bash
#SBATCH --job-name=dv_v4_shard
#SBATCH --output=/datastore/%u/delegavet/logs/v4_shard_%A_%a.out
#SBATCH --error=/datastore/%u/delegavet/logs/v4_shard_%A_%a.err
#SBATCH --account=uit
#SBATCH --partition=small
#SBATCH --exclude=h200node02
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=4
#SBATCH --mem=48G
#SBATCH --time=03:00:00
#SBATCH --gres=gpu:1g.18gb:1
# One shard of the unified run over all chains: fresh decompilation, analysis, pruning, on the node's own
# disk; only results.jsonl, Gigahorse's results.json and one archive of the pruned outputs go to /datastore
# (many small files there filled the storage quota before and cost 128 codes their graph).
# Array index -> chain and shard through DV_PLAN, lines "chain shard shards". A finished shard is skipped.
set -uo pipefail
source /datastore/$USER/delegavet/code/hpc/env.sh
set -a; source $DV/.env; set +a   # RPC for constant addresses; values are never printed
module load boost/1.81.0
cd ${DV_CODE_SNAPSHOT:?}
read -r C I N < <(sed -n "$((SLURM_ARRAY_TASK_ID + 1))p" ${DV_PLAN:?})
O=${DV_RUN_ROOT:?}/chain_$C/shard_$I; mkdir -p $O
[ -f $O/.done ] && { echo "chain $C shard $I/$N already done"; exit 0; }
L=$(mktemp -d /tmp/dv_v4.XXXXXX) || exit 1
trap 'rm -rf "$L"' EXIT
free=$(df --output=avail -BG /tmp | tail -1 | tr -dc 0-9)
echo "chain $C shard $I/$N on $(hostname), /tmp free ${free}G"
[ "$free" -ge 20 ] || { echo "not enough space on /tmp" >&2; exit 1; }
mkdir -p $L/hex $L/work
$VENV/bin/python - $DV/data/chains/$C/code/hex $L/hex $I $N <<'PY' || exit 1
import os, sys
src, dst, i, n = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
files = sorted(f for f in os.listdir(src) if f.endswith(".hex"))
for f in files[i::n]:
    os.symlink(os.path.join(src, f), os.path.join(dst, f))
print(len(files[i::n]), "of", len(files), "codes")
PY
J=${SLURM_CPUS_PER_TASK:-4}
$VENV/bin/python -m pipeline.run_batch --hex-dir $L/hex --out $L/results.jsonl --work $L/work --gigahorse $GIGAHORSE_DIR \
  --jobs $J --timeout 120 --chain $C --rpc-cache $DV/cache/rpc.sqlite || exit 1
# A code without a graph is accepted only if Gigahorse reports a timeout or an error for it.
$VENV/bin/python - $L <<'PY' || exit 1
import json, os, sys
from pathlib import Path
L = Path(sys.argv[1])
why = {Path(r[0]).stem: r[2] for r in json.loads((L / "work/results.json").read_text())}
recs = [json.loads(x) for x in (L / "results.jsonl").read_text().splitlines() if x.strip()]
none = [r["name"] for r in recs if str((r.get("reasons") or [""])[0]).startswith("no graph")]
lost = [n for n in none if not why.get(n)]
print(json.dumps({"codes": len(recs), "no_graph": len(none), "no_graph_unexplained": len(lost)}))
sys.exit(1 if lost else 0)
PY
$VENV/bin/python -m pipeline.prune_work $L/work
rm -rf $L/work/ghcache
tar -C $L -cf - work | zstd -q -T$J -3 > $O/work.tar.zst.tmp && zstd -q -t $O/work.tar.zst.tmp && mv $O/work.tar.zst.tmp $O/work.tar.zst || exit 1
cp $L/results.jsonl $O/results.jsonl && cmp $L/results.jsonl $O/results.jsonl || exit 1
cp $L/work/results.json $O/gigahorse.json && touch $O/.done
# BLOCK audit and the replay of ALLOW codes against the recovered graph need the pruned outputs, which are
# still on this disk. Their failure does not invalidate the verdicts: each writes its own marker.
mkdir -p $L/run/shard_0 && ln -s $L/work $L/run/shard_0/work
cp $L/results.jsonl $L/run/shard_0/ && cp $L/results.jsonl $L/run/
$VENV/bin/python -m experiments.audit_block --run $L/run --out $L/audit.csv && cp $L/audit.csv $O/audit.csv || echo "audit failed" >&2
$VENV/bin/python -m experiments.trace_edges --chain $C --run $L/run --hex-dir $DV/data/chains/$C/code/hex --verdict allow \
  --calls 200 --rpc-cache $L/m5.sqlite --out $L/m5.jsonl && cp $L/m5.jsonl $O/m5.jsonl || echo "M5 failed" >&2
ls -la $O
