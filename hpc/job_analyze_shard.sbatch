#!/bin/bash
#SBATCH --job-name=dv_shard
#SBATCH --output=/datastore/%u/delegavet/logs/shard_%A_%a.out
#SBATCH --error=/datastore/%u/delegavet/logs/shard_%A_%a.err
#SBATCH --account=uit
#SBATCH --ntasks=1
#SBATCH --time=2-12:00:00
# Decompile and analyse one shard of the delegate codes. Partition, slice, CPUs, and memory are given
# on the sbatch command line (hpc/submit_full.sh) so shards spread over small, normal, and large.
# Resumable: a rerun keeps the shard's working directory and only analyses what is missing.
set -uo pipefail
source /datastore/$USER/delegavet/code/hpc/env.sh
set -a; source $DV/.env; set +a   # RPC for the code of guard constants (T_c); values are never printed
module load boost/1.81.0
cd ${DV_CODE_SNAPSHOT:-$DV_CODE}   # a run pins the code it was submitted with
SHARDS=${DV_SHARDS:-30}
i=$SLURM_ARRAY_TASK_ID
HEX=${DV_HEX:-$DV/data/code/hex}
SH=${DV_RUN_DIR:-$DV/runs/full}/shard_$i
mkdir -p $SH/hex
$VENV/bin/python - "$HEX" "$SH/hex" "$SHARDS" "$i" <<'PY'
import os, sys
src, dst, n, i = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
files = sorted(f for f in os.listdir(src) if f.endswith(".hex"))
mine = [f for k, f in enumerate(files) if k % n == i]
for f in mine:
    link = os.path.join(dst, f)
    if not os.path.exists(link):
        os.symlink(os.path.join(src, f), link)
print(f"shard {i}/{n}: {len(mine)} of {len(files)} codes")
PY
$VENV/bin/python -m pipeline.run_batch --hex-dir $SH/hex --out $SH/results.jsonl --work $SH/work \
  --gigahorse $GIGAHORSE_DIR --jobs ${SLURM_CPUS_PER_TASK:-4} --timeout ${DV_TIMEOUT:-120} ${DV_CHAIN:+--chain $DV_CHAIN --rpc-cache $DV/cache/rpc.sqlite} ${DV_GH_FLAGS:-}
rc=$?
# keep only what the analysis and experiments read (and the decompile cache): storage quota
[ $rc = 0 ] && $VENV/bin/python -m pipeline.prune_work $SH/work
exit $rc
