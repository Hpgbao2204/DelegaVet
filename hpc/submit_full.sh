#!/bin/bash -l
# Queue the full analysis now: shards spread over large, normal, and small, all waiting for the data
# export (afterok), then a merge that waits for every shard. Usage: submit_full.sh <export_job_id>
set -euo pipefail
DEP=${1:?export job id}
cd /datastore/$USER/delegavet/code
S=${DV_SHARDS:-30}
L=$(sbatch --parsable --dependency=afterok:$DEP -p large  --gres=gpu:3g.71gb:1 -c 16 --mem=120G --array=0-11%3  --export=ALL,DV_SHARDS=$S hpc/job_analyze_shard.sbatch)
N=$(sbatch --parsable --dependency=afterok:$DEP -p normal --gres=gpu:2g.35gb:1 -c 8  --mem=60G  --array=12-23%5 --export=ALL,DV_SHARDS=$S hpc/job_analyze_shard.sbatch)
M=$(sbatch --parsable --dependency=afterok:$DEP -p small  --gres=gpu:1g.18gb:1 -c 4  --mem=50G  --array=24-29%3 --export=ALL,DV_SHARDS=$S hpc/job_analyze_shard.sbatch)
G=$(sbatch --parsable --dependency=afterany:$L:$N:$M hpc/job_merge.sbatch)
echo "shards: large=$L normal=$N small=$M merge=$G"
