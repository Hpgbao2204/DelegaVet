#!/bin/bash
#SBATCH --job-name=dv_llama_setup
#SBATCH --output=/datastore/%u/delegavet/logs/llama_setup_%j.out
#SBATCH --error=/datastore/%u/delegavet/logs/llama_setup_%j.err
#SBATCH --account=uit
#SBATCH --partition=small
#SBATCH --qos=mig1-18
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=4
#SBATCH --mem=32G
#SBATCH --time=04:00:00
#SBATCH --gres=gpu:1g.18gb:1
#SBATCH --exclude=h200node02
# Build llama.cpp (CUDA) into envs/llama.cpp and download the 4-bit GGUF of the B6 model.
set -uo pipefail
source /datastore/$USER/delegavet/code/hpc/env.sh
TAG=${DV_LLAMA_TAG:?llama.cpp release tag}
SRC=$DV/envs/llama.cpp
CUDA=/cm/shared/apps/cuda12.9/toolkit/12.9.1
[ -x $CUDA/bin/nvcc ] || CUDA=$(dirname $(dirname $(find /cm/shared/apps/cuda12.9 -name nvcc -type f | head -1)))
[ -d $SRC ] || git clone -q --depth 1 --branch $TAG https://github.com/ggml-org/llama.cpp $SRC || exit 1
git -C $SRC log -1 --format='llama.cpp %H'
uv venv -q --allow-existing $DV/envs/cmake && uv pip install -q --python $DV/envs/cmake/bin/python cmake ninja || exit 1
export PATH=$DV/envs/cmake/bin:$CUDA/bin:$PATH
unset CPATH LIBRARY_PATH
B=${SLURM_TMPDIR:-/tmp}/dv_llama_$SLURM_JOB_ID
trap 'rm -rf $B' EXIT
cmake -S $SRC -B $B -G Ninja -DCMAKE_BUILD_TYPE=Release -DGGML_CUDA=ON -DCMAKE_CUDA_COMPILER=$CUDA/bin/nvcc \
  -DCMAKE_CUDA_ARCHITECTURES=90 -DBUILD_SHARED_LIBS=OFF -DLLAMA_BUILD_TESTS=OFF -DLLAMA_BUILD_EXAMPLES=OFF \
  -DCMAKE_BUILD_RPATH=$CUDA/lib64 >/dev/null || exit 1
cmake --build $B --target llama-server -j 4 | tail -2 || exit 1
mkdir -p $SRC/bin && cp $B/bin/llama-server $SRC/bin/ || exit 1
$SRC/bin/llama-server --version
$DV/envs/vllm/bin/hf download ${DV_GGUF_REPO:-unsloth/Qwen3-Coder-30B-A3B-Instruct-GGUF} \
  ${DV_GGUF_FILE:-Qwen3-Coder-30B-A3B-Instruct-Q4_K_M.gguf} --quiet || exit 1
echo setup done
