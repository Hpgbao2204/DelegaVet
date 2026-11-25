#!/bin/bash -l
# Run on the login node: print cluster info and submit the probe job.
# CPU-only jobs (no --gres) are rejected with "Invalid qos specification", so every job requests a MIG slice.
HERE="$(cd "$(dirname "$0")" && pwd)"
D=/datastore/$USER/delegavet/test; mkdir -p "$D"
cp "$HERE"/probe_body.sh "$HERE"/probe_gpu.sbatch "$D"/
bash "$HERE"/login_probe.sh || true
echo "== submit"
(cd "$D" && sbatch probe_gpu.sbatch)
squeue -u "$USER"
