#!/bin/bash
#SBATCH --job-name=dv_merge
#SBATCH --output=/datastore/%u/delegavet/logs/merge_%j.out
#SBATCH --error=/datastore/%u/delegavet/logs/merge_%j.err
#SBATCH --account=uit
#SBATCH --partition=small
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=2
#SBATCH --mem=8G
#SBATCH --time=01:00:00
#SBATCH --gres=gpu:1g.18gb:1
# Merge shard results and print the verdict distribution.
source /datastore/$USER/delegavet/code/hpc/env.sh
R=${DV_RUN_DIR:-$DV/runs/full}; cat $R/shard_*/results.jsonl > $R/results.jsonl; export R
$VENV/bin/python - <<'PY'
import json, os, collections
recs = [json.loads(l) for l in open(os.environ["R"] + "/results.jsonl")]
print(len(recs), "codes", dict(collections.Counter(r["verdict"] for r in recs)))
reasons = collections.Counter(r["reasons"][0].split(" at ")[0] if r.get("reasons") else "-" for r in recs if r["verdict"] != "allow")
print("first reasons:", reasons.most_common(10))
PY
