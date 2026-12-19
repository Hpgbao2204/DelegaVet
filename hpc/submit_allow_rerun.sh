#!/bin/bash -l
# Rerun the current client on the codes that an earlier run allowed (client-v3.3: a new effect can
# only make verdicts more severe, so only ALLOW codes can change). For each chain: link the ALLOW codes
# and the constant delegate-call targets they resolved into $D/runs/<tag>/chain_<c>/hex (with
# addresses.json), then analyse them with job_analyze_shard on a pinned snapshot, fresh decompilation.
# Usage: submit_allow_rerun.sh <tag> [chains...]
set -euo pipefail
TAG=${1:?tag}; shift
CHAINS=${*:-10 42161 8453 1 56}
D=/datastore/$USER/delegavet
SNAP=${DV_SNAPSHOT:-$(bash $D/code/hpc/snapshot.sh)}
cd $SNAP
for C in $CHAINS; do
  R=$D/runs/$TAG/chain_$C; mkdir -p $R/hex
  python3 - "$D/runs/chain_$C/results.jsonl" "$D/data/chains/$C/code/hex" "$R/hex" <<'PY'
import json, os, shutil, sys
res, src, dst = sys.argv[1:]
names = set()
for l in open(res):
    r = json.loads(l)
    if r["verdict"] == "allow":
        names.add(r["name"]); names.update(r.get("libraries") or [])
for n in sorted(names):
    f = os.path.join(src, n + ".hex")
    if os.path.exists(f) and not os.path.exists(os.path.join(dst, n + ".hex")):
        os.symlink(f, os.path.join(dst, n + ".hex"))
a = os.path.join(src, "addresses.json")
if os.path.exists(a):
    shutil.copy(a, os.path.join(dst, "addresses.json"))
print(f"{res}: {len(names)} codes linked")
PY
  S=${DV_SHARDS:-2}
  J=$(sbatch --parsable -p normal --gres=gpu:2g.35gb:1 -c 8 --mem=60G --time=04:00:00 --array=0-$((S - 1)) \
       --job-name=dv_allow$C \
       --export=ALL,DV_SHARDS=$S,DV_HEX=$R/hex,DV_RUN_DIR=$R,DV_CHAIN=$C,DV_CODE_SNAPSHOT=$SNAP hpc/job_analyze_shard.sbatch)
  echo "chain $C: $J"
done
