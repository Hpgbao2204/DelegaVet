#!/bin/bash
#SBATCH --job-name=dv_gaps
#SBATCH --output=/datastore/%u/delegavet/logs/gaps_%j.out
#SBATCH --error=/datastore/%u/delegavet/logs/gaps_%j.err
#SBATCH --account=uit
#SBATCH --partition=small
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=4
#SBATCH --mem=16G
#SBATCH --time=24:00:00
#SBATCH --gres=gpu:1g.18gb:1
# Excise zero-filled holes from finished export segments (DV_SEGMENTS, e.g. "1_5 8453_5") and export the
# missing block ranges into auths_<chain>_<seg>gap<k>.csv (aggregate reads auths_<chain>_*.csv).
set -uo pipefail
source /datastore/$USER/delegavet/code/hpc/env.sh
set -a; source $DV/.env; set +a
cd $DV_CODE
T=$DV/data/type4
for s in ${DV_SEGMENTS:?}; do
  f=$T/auths_$s.csv
  [ -f $f.gaps ] || $VENV/bin/python -m collect.excise_holes $f || exit 1
  [ -f $f.gaps ] || continue
  chain=${s%%_*}; k=0
  while read lo hi; do
    g=$T/auths_${s}gap$k.csv
    if [ ! -e $g.done ]; then
      for attempt in $(seq 1 30); do
        $VENV/bin/python -m collect.hypersync_type4 --chain $chain --from-block $lo ${hi:+--to-block $hi} --out $g >> $g.log 2>&1
        tail -1 $g.log | grep -q '^done:' && { date > $g.done; break; }
        sleep 30
      done
      [ -e $g.done ] || { echo "gap $g failed"; exit 1; }
    fi
    k=$((k + 1))
  done < $f.gaps
  echo "$s: holes excised, $k gap range(s) exported"
done
