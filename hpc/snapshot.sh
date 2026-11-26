#!/bin/bash -l
# Copy the current code to a snapshot named by its commit and print the path; pass it to jobs as
# DV_CODE_SNAPSHOT so that a later sync does not change a run in flight.
set -euo pipefail
D=/datastore/$USER/delegavet
C=$(cat $D/code/COMMIT)
S=$D/code_snapshots/$C
if [ ! -d $S ]; then mkdir -p $D/code_snapshots && cp -a $D/code $S; fi
echo $S
