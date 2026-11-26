#!/bin/bash
#SBATCH --job-name=dv_prep
#SBATCH --output=/datastore/%u/delegavet/logs/prep_%j.out
#SBATCH --error=/datastore/%u/delegavet/logs/prep_%j.err
#SBATCH --account=uit
#SBATCH --partition=normal
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=8
#SBATCH --mem=48G
#SBATCH --time=12:00:00
#SBATCH --gres=gpu:2g.35gb:1
# One chain: compress rows to Parquet, aggregate per delegate, and download the code of each delegate.
set -uo pipefail
source /datastore/$USER/delegavet/code/hpc/env.sh
set -a; source $DV/.env; set +a
cd $DV_CODE
C=${DV_CHAIN:?set DV_CHAIN}
OUT=$DV/data/chains/$C
[ -s $OUT/delegates.csv ] || $VENV/bin/python -m collect.aggregate --chain $C --type4 $DV/data/type4 --out $OUT --threads 4 || exit 1
$VENV/bin/python -m collect.fetch_code --index $OUT/delegates.csv --out $OUT/code --cache $DV/cache/rpc.sqlite --rate 10 || exit 1
echo "chain $C: $(ls $OUT/code/hex | wc -l) distinct codes"
