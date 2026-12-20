#!/bin/bash -l
# Rerun the current client (fresh decompilation) on a list of codes per chain, like submit_allow_rerun.sh:
# the codes in $DV_LIST_DIR/<prefix>_<c>.txt and the constant delegate-call targets they resolved.
# Small partition, 4 CPUs, 48G, 4 h per shard.
# Usage: submit_list_rerun.sh <tag> <list prefix> [chains...]
set -euo pipefail
TAG=${1:?tag}; PFX=${2:?list prefix}; shift 2
CHAINS=${*:-10 42161 8453 1 56}
D=/datastore/$USER/delegavet
SNAP=${DV_SNAPSHOT:-$(bash $D/code/hpc/snapshot.sh)}
cd $SNAP
for C in $CHAINS; do
  R=$D/runs/$TAG/chain_$C; mkdir -p $R/hex
  python3 - "$D/runs/v32_results/chain_$C.jsonl" "${PFX}_$C.txt" "$D/data/chains/$C/code/hex" "$R/hex" <<'PY'
import json, os, shutil, sys
res, lst, src, dst = sys.argv[1:]
want = {l.strip() for l in open(lst) if l.strip()}
names = set()
for l in open(res):
    r = json.loads(l)
    if r["name"] in want:
        names.add(r["name"]); names.update(r.get("libraries") or [])
for n in sorted(names):
    f = os.path.join(src, n + ".hex")
    if os.path.exists(f) and not os.path.exists(os.path.join(dst, n + ".hex")):
        os.symlink(f, os.path.join(dst, n + ".hex"))
a = os.path.join(src, "addresses.json")
if os.path.exists(a):
    shutil.copy(a, os.path.join(dst, "addresses.json"))
print(f"{lst}: {len(want)} listed, {len(names)} codes linked")
PY
  S=${DV_SHARDS:-4}
  J=$(sbatch --parsable -p small --gres=gpu:1g.18gb:1 -c 4 --mem=48G --time=04:00:00 --array=0-$((S - 1)) \
       --job-name=dv_list$C \
       --export=ALL,DV_SHARDS=$S,DV_HEX=$R/hex,DV_RUN_DIR=$R,DV_CHAIN=$C,DV_CODE_SNAPSHOT=$SNAP hpc/job_analyze_shard.sbatch)
  echo "chain $C: $J"
done
