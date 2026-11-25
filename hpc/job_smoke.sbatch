#!/bin/bash
#SBATCH --job-name=dv_smoke
#SBATCH --output=/datastore/%u/delegavet/logs/smoke_%j.out
#SBATCH --error=/datastore/%u/delegavet/logs/smoke_%j.err
#SBATCH --account=uit
#SBATCH --partition=small
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=4
#SBATCH --mem=32G
#SBATCH --time=02:00:00
#SBATCH --gres=gpu:1g.18gb:1
# Build the Gigahorse decompiler and check every tool once.
set -uo pipefail
source /datastore/$USER/delegavet/code/hpc/env.sh
cd $DV_CODE
echo "== host $(hostname) cpus $(nproc)"
echo "== python + tests";   uv pip install --python $VENV/bin/python -q -e ".[dev]" && $VENV/bin/python -m pytest -q
echo "== souffle";          souffle --version | head -1
echo "== foundry";          anvil --version; forge --version | head -1
echo "== souffle-addon"
module load boost/1.81.0
if [ ! -e $GIGAHORSE_DIR/souffle-addon/libfunctors.so ]; then
  (cd $GIGAHORSE_DIR/souffle-addon && make -j 4 libsoufflenum.so WORD_SIZE=$(souffle --version | sed -n 3p | cut -c12,13)) 2>&1 | tail -5
fi
ls -la $GIGAHORSE_DIR/souffle-addon/libfunctors.so
echo "== gigahorse decompile (sample contract)"
mkdir -p $DV/runs/smoke && cd $DV/runs/smoke
# Minimal runtime bytecode: CALLER, ADDRESS, EQ guard, then SELFDESTRUCT(CALLER)
echo "0x333014600b57600080fd5b33ff" > sample.hex
time uv run --project $GIGAHORSE_DIR $GIGAHORSE_DIR/gigahorse.py -j 4 -T 600 sample.hex 2>&1 | tail -20
ls -la .temp/sample/out 2>/dev/null | head
echo "== smoke: done"
