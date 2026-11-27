#!/bin/bash
#SBATCH --job-name=dv_e2e
#SBATCH --output=/datastore/%u/delegavet/logs/e2e_%j.out
#SBATCH --error=/datastore/%u/delegavet/logs/e2e_%j.err
#SBATCH --account=uit
#SBATCH --partition=normal
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=8
#SBATCH --mem=64G
#SBATCH --time=03:00:00
#SBATCH --gres=gpu:2g.35gb:1
# Compile the smoke delegates, decompile them with the DelegaVet client, and compare verdicts.
set -uo pipefail
source /datastore/$USER/delegavet/code/hpc/env.sh
module load boost/1.81.0
cd $DV_CODE
uv pip install --python $VENV/bin/python -q -e .
RUN=${DV_RUN:-$DV/runs/e2e_smoke}; rm -rf $RUN; mkdir -p $RUN
# Variants: v1 = default profile, v2..v6 = the other compiler profiles (DV_VARIANTS="1" for a quick run).
for v in ${DV_VARIANTS:-1 2 3 4 5 6}; do
  prof=default; [ "$v" = 1 ] || prof=v$v
  (cd adversarial && FOUNDRY_PROFILE=$prof forge build --quiet --out $RUN/forge-$v --cache-path $RUN/cache-$v) || exit 1
  $VENV/bin/python -m pipeline.export_runtime $RUN/forge-$v $RUN/hex adversarial/foundry.toml _v$v
done
time $VENV/bin/python -m pipeline.run_batch --hex-dir $RUN/hex --out $RUN/results.jsonl \
  --gigahorse $GIGAHORSE_DIR --jobs 8 --timeout 600 ${DV_GH_FLAGS:-}
$VENV/bin/python -m pipeline.prune_work $RUN/results.work
rm -rf $RUN/forge-* $RUN/cache-*   # compiler outputs, rebuilt from source on every run
$VENV/bin/python -m pipeline.check_expected $RUN/results.jsonl adversarial/expected.json --variants
