#!/bin/bash -l
# Light, network-bound setup on the login node (downloads and unpacking only; builds run in jobs).
set -euo pipefail
source "$(dirname "$0")/env.sh"
mkdir -p $DV/{envs,cache,models,data,runs,logs} $UV_INSTALL_DIR
dl=$DV/cache/downloads; mkdir -p $dl

# uv (Astral's official installer)
if ! command -v uv >/dev/null; then
  curl -LsSf https://astral.sh/uv/install.sh | env UV_INSTALL_DIR=$UV_INSTALL_DIR UV_NO_MODIFY_PATH=1 sh
fi
uv --version

# Souffle 2.5 for Ubuntu 24.04, unpacked without root; sqlite3/ffi dev headers for compiled mode
SOUFFLE_DEB=x86_64-ubuntu-2404-souffle-2.5-Linux.deb
if [ ! -x $SOUFFLE_ROOT/usr/bin/souffle ]; then
  cd $dl
  curl -fsSLO https://github.com/souffle-lang/souffle/releases/download/2.5/$SOUFFLE_DEB
  curl -fsSL https://github.com/souffle-lang/souffle/releases/download/2.5/sha512sum.txt -o souffle-2.5.sha512
  grep " $SOUFFLE_DEB\$" souffle-2.5.sha512 | sha512sum -c -
  dpkg -x $SOUFFLE_DEB $SOUFFLE_ROOT
  apt-get download libsqlite3-dev libffi-dev libncurses-dev zlib1g-dev 2>/dev/null || true
  for d in libsqlite3-dev_*.deb libffi-dev_*.deb libncurses-dev_*.deb zlib1g-dev_*.deb; do
    [ -f "$d" ] && dpkg -x "$d" $SOUFFLE_ROOT
  done
fi
# The .deb hardcodes /usr/lib/x86_64-linux-gnu/*.so development links that the cluster lacks:
# point the links in our root at the system runtime libraries and make the compile script use them.
L=$SOUFFLE_ROOT/usr/lib/x86_64-linux-gnu
ln -sf /usr/lib/x86_64-linux-gnu/libsqlite3.so.0 $L/libsqlite3.so
ln -sf /usr/lib/x86_64-linux-gnu/libffi.so.8 $L/libffi.so
ln -sf /usr/lib/x86_64-linux-gnu/libz.so.1 $L/libz.so
printf 'INPUT(/usr/lib/x86_64-linux-gnu/libncurses.so.6 /usr/lib/x86_64-linux-gnu/libtinfo.so.6)
' > $L/libncurses.so
sed -i "s#/usr/lib/x86_64-linux-gnu/#$L/#g" $SOUFFLE_ROOT/usr/bin/souffle-compile.py
souffle --version | head -2

# Foundry (official installer), installed under $FOUNDRY_DIR
if [ ! -x $FOUNDRY_DIR/bin/anvil ]; then
  curl -fsSL https://foundry.paradigm.xyz | FOUNDRY_DIR=$FOUNDRY_DIR bash
  FOUNDRY_DIR=$FOUNDRY_DIR $FOUNDRY_DIR/bin/foundryup
fi
anvil --version

# Gigahorse toolchain (sources; clients are compiled in a job)
if [ ! -d $GIGAHORSE_DIR/.git ]; then
  git clone --recursive --depth 1 https://github.com/nevillegrech/gigahorse-toolchain $GIGAHORSE_DIR
fi
git -C $GIGAHORSE_DIR log -1 --format='gigahorse %h %cd'
# Z3 for souffle-addon (Boost comes from the cluster module boost/1.81.0)
if [ ! -e $SOUFFLE_ROOT/usr/include/z3.h ]; then
  (cd $dl && apt-get download libz3-dev libz3-4 && for d in libz3-dev_*.deb libz3-4_*.deb; do dpkg -x "$d" $SOUFFLE_ROOT; done)
fi
# Gigahorse's own Python environment (pinned CPython 3.13 in $GIGAHORSE_DIR/.venv)
(cd $GIGAHORSE_DIR && uv sync -q)

# Python 3.12 venv for the analysis code
if [ ! -x $VENV/bin/python ]; then
  uv venv --python 3.12 $VENV
fi
$VENV/bin/python --version
echo "setup_login: done"
