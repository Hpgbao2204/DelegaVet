#!/bin/bash
# Copy the committed tree (HEAD) to /datastore/$USER/delegavet/code on the cluster via plink (Pageant key).
set -euo pipefail
HOST=${DV_HOST:-dungtrt@hpc.uit.edu.vn}
PLINK=${PLINK:-"/c/Program Files/PuTTY/plink.exe"}
cd "$(git rev-parse --show-toplevel)"
git archive --format=tar HEAD | "$PLINK" -batch -agent "$HOST" \
  'D=/datastore/$USER/delegavet/code; mkdir -p $D && tar -xm -C $D && echo "synced $(ls $D | wc -l) entries to $D"'
# record the commit so every output can be tagged with it
git rev-parse --short HEAD | "$PLINK" -batch -agent "$HOST" 'cat > /datastore/$USER/delegavet/code/COMMIT'
