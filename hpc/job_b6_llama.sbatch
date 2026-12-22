#!/bin/bash
#SBATCH --job-name=dv_b6_q4
#SBATCH --output=/datastore/%u/delegavet/logs/b6q4_%A_%a.out
#SBATCH --error=/datastore/%u/delegavet/logs/b6q4_%A_%a.err
#SBATCH --account=uit
#SBATCH --partition=small
#SBATCH --qos=mig1-18
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=4
#SBATCH --mem=48G
#SBATCH --time=04:00:00
#SBATCH --gres=gpu:1g.18gb:1
#SBATCH --exclude=h200node02
#SBATCH --array=1-5%2
# B6 on the smallest slice: the same prompts and calibration as job_b6, the 4-bit GGUF in llama.cpp.
# DV_B6_ARGS="--probe 10" times about ten codes and writes no results.
set -uo pipefail
source /datastore/$USER/delegavet/code/hpc/env.sh
cd ${DV_CODE_SNAPSHOT:-$DV_CODE}
R=$DV/runs/rq1
O=$DV/runs/review/b6q4
GGUF=$($DV/envs/vllm/bin/hf download ${DV_GGUF_REPO:-unsloth/Qwen3-Coder-30B-A3B-Instruct-GGUF} \
  ${DV_GGUF_FILE:-Qwen3-Coder-30B-A3B-Instruct-Q4_K_M.gguf} --quiet | tail -1) || exit 1
nvidia-smi -L
echo "gguf $GGUF"
mkdir -p $O
$DV/envs/vllm/bin/python -m baselines.b6_llm_cv --labels $R/labels.csv --b123 $R/b123_cv.jsonl --work $R/work \
  --gigahorse $GIGAHORSE_DIR --model Qwen/Qwen3-Coder-30B-A3B-Instruct --gguf $GGUF \
  --llama-server $DV/envs/llama.cpp/bin/llama-server --n-cpu-moe ${DV_N_CPU_MOE:-14} \
  --port $((20000 + SLURM_JOB_ID % 20000)) --seeds $SLURM_ARRAY_TASK_ID ${DV_B6_ARGS:-} \
  --out $O/b6_cv.$SLURM_ARRAY_TASK_ID.jsonl
