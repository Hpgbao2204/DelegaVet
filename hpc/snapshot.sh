#!/bin/bash -l
# Copy the current code to a snapshot named by its commit and print the path; pass it to jobs as
# DV_CODE_SNAPSHOT so that a later sync does not change a run in flight.
# The copy goes through tar, not cp: cp on this NFS mount (server-side copy) produced zero-filled files.
# Every file is verified against the source before the snapshot is used (bytecode caches, which a
# running job may rewrite, are left out).
set -euo pipefail
D=/datastore/$USER/delegavet
C=$(cat $D/code/COMMIT)
S=$D/code_snapshots/$C
if [ ! -f $S/.verified ]; then
  rm -rf $S.tmp; mkdir -p $S.tmp
  (cd $D/code && tar cf - --exclude=__pycache__ .) | (cd $S.tmp && tar xf -)
  (cd $D/code && find . -type f ! -name .verified ! -path '*/__pycache__/*' -print0 | xargs -0 sha256sum) > $S.tmp/.sums
  (cd $S.tmp && sha256sum --quiet -c .sums) >&2 || { echo "snapshot $C differs from the code" >&2; exit 1; }
  touch $S.tmp/.verified
  rm -rf $S; mv $S.tmp $S
fi
echo $S
