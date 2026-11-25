# Source in every job and login shell:  source /datastore/$USER/delegavet/code/hpc/env.sh
# Keeps every cache, toolchain, and model under /datastore so that /home stays small.
export DV=/datastore/$USER/delegavet
export DV_CODE=$DV/code
export UV_INSTALL_DIR=$DV/envs/uv/bin
export UV_CACHE_DIR=$DV/cache/uv
export UV_PYTHON_INSTALL_DIR=$DV/envs/python
export PIP_CACHE_DIR=$DV/cache/pip
export XDG_CACHE_HOME=$DV/cache/xdg
export HF_HOME=$DV/models/hf
export FOUNDRY_DIR=$DV/envs/foundry
export SOUFFLE_ROOT=$DV/envs/souffle
export GIGAHORSE_DIR=$DV/envs/gigahorse
export VENV=$DV/envs/venv
export PATH=$UV_INSTALL_DIR:$FOUNDRY_DIR/bin:$SOUFFLE_ROOT/usr/bin:$VENV/bin:$PATH
export LD_LIBRARY_PATH=$SOUFFLE_ROOT/usr/lib/x86_64-linux-gnu:$SOUFFLE_ROOT/usr/lib:${LD_LIBRARY_PATH:-}
# Headers for Souffle's compiled mode (souffle, sqlite3, ffi extracted from .deb packages)
export CPATH=$SOUFFLE_ROOT/usr/include:${CPATH:-}
export LIBRARY_PATH=$SOUFFLE_ROOT/usr/lib/x86_64-linux-gnu:${LIBRARY_PATH:-}
