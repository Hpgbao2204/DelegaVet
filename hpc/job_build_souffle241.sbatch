#!/bin/bash
#SBATCH --job-name=dv_souffle241
#SBATCH --output=/datastore/%u/delegavet/logs/souffle241_%j.out
#SBATCH --error=/datastore/%u/delegavet/logs/souffle241_%j.out
#SBATCH --account=uit
#SBATCH --partition=normal
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=8
#SBATCH --mem=48G
#SBATCH --time=03:00:00
#SBATCH --gres=gpu:2g.35gb:1
# Build Souffle 2.4.1 (the version Gigahorse is tested with) from source into $DV/envs/souffle241.
set -euo pipefail
source /datastore/$USER/delegavet/code/hpc/env.sh
PREFIX=$DV/envs/souffle241
SRC=$DV/cache/downloads/souffle-2.4.1
[ -x $DV/envs/tools/bin/cmake ] || uv tool install --tool-dir $DV/envs/tools/uv --tool-bin-dir $DV/envs/tools/bin cmake
export PATH=$DV/envs/tools/bin:$PATH
if [ ! -d $SRC ]; then
  curl -fsSL https://github.com/souffle-lang/souffle/archive/refs/tags/2.4.1.tar.gz | tar -xz -C $DV/cache/downloads
fi
cd $SRC
cmake -S . -B build -DCMAKE_INSTALL_PREFIX=$PREFIX -DSOUFFLE_DOMAIN_64BIT=ON -DSOUFFLE_ENABLE_TESTING=OFF \
  -DSOUFFLE_USE_SQLITE=OFF -DSOUFFLE_USE_ZLIB=ON -DSOUFFLE_USE_LIBFFI=OFF -DCMAKE_BUILD_TYPE=Release
cmake --build build -j 8
cmake --install build
$PREFIX/bin/souffle --version
