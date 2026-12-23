#!/bin/bash
#SBATCH --job-name=dv_v4_post
#SBATCH --output=/datastore/%u/delegavet/logs/v4_post_%j.out
#SBATCH --error=/datastore/%u/delegavet/logs/v4_post_%j.err
#SBATCH --account=uit
#SBATCH --partition=normal
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=8
#SBATCH --mem=60G
#SBATCH --time=02:00:00
#SBATCH --gres=gpu:2g.35gb:1
# After every shard of the unified run: merge (fails if a shard or a replay is missing), then the counts that
# depend only on the merged verdicts. DV_MERGE=final merges the re-analysis instead. A failure of a count is reported and does not stop the others.
set -uo pipefail
source /datastore/$USER/delegavet/code/hpc/env.sh
set -a; source $DV/.env; set +a   # block times of rq4
R=${DV_RUN_ROOT:?}; T=$R/tools/experiments; RQ=$DV/runs/rq1; B6=$DV/runs/review/b6q4/b6_all.jsonl; PY=$VENV/bin/python
mkdir -p $R/review2; cd ${DV_CODE_SNAPSHOT:?}
$PY $T/v4_merge.py ${DV_MERGE:-results} --root $R --plan ${DV_PLAN:?} --data $DV/data || exit 1
CH="10 42161 8453 1 56"; VC=""; for c in $CH; do VC="$VC $DV/data/labels/labels_by_code_$c.csv"; done
for k in results results_code; do
  RES=""; for c in $CH; do RES="$RES $R/chain_$c/$k.jsonl"; done
  $PY -m experiments.rq1_cv --labels $RQ/labels.csv --delegavet $RES --vendor-codes $VC --b123 $RQ/b123_cv.jsonl \
    --b5 $RQ/b5.jsonl --b6 $B6 --out $R/rq1_cv_$k.json > /dev/null || echo "rq1_cv $k failed" >&2
  $PY $T/review2.py bootstrap --b123 $RQ/b123_cv.jsonl --b5 $RQ/b5.jsonl --b6 $B6 --delegavet $RES \
    --vendor-codes $VC --out $R/review2/bootstrap_v4_$k.json > /dev/null || echo "bootstrap $k failed" >&2
done
TMPD=$(mktemp -d /tmp/dv_v4.XXXXXX) || exit 1
trap 'rm -rf "${TMPD:?}"' EXIT
for c in $CH; do
  CD=$DV/data/chains/$c
  $PY $T/review2.py shift --chain $c --old $DV/runs/v33_merged/chain_$c/results.jsonl --new $R/chain_$c/results_code.jsonl \
    --out $R/review2/shift_v33_v4_$c.json > /dev/null || echo "shift $c failed" >&2
  $PY $T/review2.py pairs --chain $c --auths $CD/auths.parquet --delegates $CD/code/delegates.csv --threads 8 \
    --results $R/chain_$c/results.jsonl --tmp $TMPD --out $R/review2/v4_pairs_$c.json > /dev/null || echo "pairs $c failed" >&2
  $PY -m experiments.rq4 --chain $c --chain-dir $CD --results $R/chain_$c/results.jsonl \
    --labels $DV/data/labels/labels_by_code_$c.csv --out $R/chain_$c/rq4 \
    --other-chains $(for o in 1 10 56 8453 42161; do [ $o = $c ] || printf "%s " $o; done) || echo "rq4 $c failed" >&2
  echo "counts of chain $c done $(date +%T)"
done
