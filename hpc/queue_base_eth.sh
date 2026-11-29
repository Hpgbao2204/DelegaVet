#!/bin/bash -l
# Unattended queue: compress the raw CSVs of finished chains one at a time, and run Base, then Ethereum,
# on the pinned client (E2 on real code held back), each chain's CSVs compressed after its analysis.
# Usage: queue_base_eth.sh <job id of the running chain-10 compression>
set -euo pipefail
D=/datastore/$USER/delegavet
cd $D/code
SNAP=$D/code_snapshots/${DV_CLIENT:-5b75b87}
Z10=${1:?compression job of chain 10}
Z42161=$(sbatch --parsable --dependency=afterok:$Z10 --export=ALL,DV_CHAINS=42161 hpc/job_compress.sbatch)
ids() { sed -n 's/.*rq4=\([0-9]*\).*rq3=\([0-9]*\).*/\1:\2/p'; }
OUT=$(DV_SNAPSHOT=$SNAP DV_NO_E2=1 bash hpc/submit_chain.sh 8453 $Z42161); echo "$OUT"
B=$(echo "$OUT" | ids)
Z8453=$(sbatch --parsable --dependency=afterok:$B --export=ALL,DV_CHAINS=8453 hpc/job_compress.sbatch)
OUT=$(DV_SNAPSHOT=$SNAP DV_NO_E2=1 bash hpc/submit_chain.sh 1 $Z8453); echo "$OUT"
E=$(echo "$OUT" | ids)
Z1=$(sbatch --parsable --dependency=afterok:$E --export=ALL,DV_CHAINS=1 hpc/job_compress.sbatch)
echo "compress: 10=$Z10 42161=$Z42161 8453=$Z8453 1=$Z1"
