#!/bin/bash
#SBATCH --job-name=dv_b6
#SBATCH --output=/datastore/%u/delegavet/logs/b6_%A_%a.out
#SBATCH --error=/datastore/%u/delegavet/logs/b6_%A_%a.err
#SBATCH --account=uit
#SBATCH --partition=normal
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=8
#SBATCH --mem=64G
#SBATCH --time=04:00:00
#SBATCH --gres=gpu:3g.71gb:1
#SBATCH --array=1-5
# B6: the tuned LLM baseline on the 5x5 folds, one seed per array task (minor 13).
set -uo pipefail
source /datastore/$USER/delegavet/code/hpc/env.sh
cd ${DV_CODE_SNAPSHOT:-$DV_CODE}
MODEL=${DV_LLM_MODEL:-Qwen/Qwen3-Coder-30B-A3B-Instruct-FP8}
R=$DV/runs/rq1
nvidia-smi -L
$DV/envs/vllm/bin/hf download $MODEL --quiet || exit 1
$DV/envs/vllm/bin/python -m baselines.b6_llm_cv --labels $R/labels.csv --b123 $R/b123_cv.jsonl --work $R/work \
  --gigahorse $GIGAHORSE_DIR --model $MODEL --seeds $SLURM_ARRAY_TASK_ID --out $DV/runs/review/b6/b6_cv.$SLURM_ARRAY_TASK_ID.jsonl
