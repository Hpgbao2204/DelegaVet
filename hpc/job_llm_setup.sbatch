#!/bin/bash
#SBATCH --job-name=dv_llm_setup
#SBATCH --output=/datastore/%u/delegavet/logs/llm_setup_%j.out
#SBATCH --error=/datastore/%u/delegavet/logs/llm_setup_%j.err
#SBATCH --account=uit
#SBATCH --partition=normal
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=8
#SBATCH --mem=64G
#SBATCH --time=04:00:00
#SBATCH --gres=gpu:2g.35gb:1
# Install vLLM into its own venv, download the B5 model, and run one batched prompt.
set -uo pipefail
source /datastore/$USER/delegavet/code/hpc/env.sh
LLM_VENV=$DV/envs/vllm
MODEL=${DV_LLM_MODEL:-Qwen/Qwen2.5-Coder-32B-Instruct-AWQ}
nvidia-smi -L
[ -x $LLM_VENV/bin/python ] || uv venv -q --python 3.12 $LLM_VENV
[ -x $LLM_VENV/bin/vllm ] || uv pip install -q --python $LLM_VENV/bin/python vllm "huggingface_hub[cli]" 2>&1 | tail -3
$LLM_VENV/bin/python -c "import vllm, torch; print('vllm', vllm.__version__, 'torch', torch.__version__, 'cuda', torch.cuda.is_available())"
time $LLM_VENV/bin/hf download $MODEL --quiet
du -sh $HF_HOME
time $LLM_VENV/bin/python $DV_CODE/baselines/llm_smoke.py $MODEL
