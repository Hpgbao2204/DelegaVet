#!/bin/bash
#SBATCH --job-name=dv_rq1
#SBATCH --output=/datastore/%u/delegavet/logs/rq1_%j.out
#SBATCH --error=/datastore/%u/delegavet/logs/rq1_%j.err
#SBATCH --account=uit
#SBATCH --partition=normal
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=8
#SBATCH --mem=64G
#SBATCH --time=12:00:00
#SBATCH --gres=gpu:2g.35gb:1
# RQ1 on the labelled codes of the chains in DV_CHAINS: DelegaVet (chain results), B0 allow-list, B1-B3
# (baselines.learned, temporal split at DV_CUTOFF) and B5 (vLLM on Gigahorse TAC); then experiments.rq1.
set -uo pipefail
source /datastore/$USER/delegavet/code/hpc/env.sh
set -a; source $DV/.env; set +a
module load boost/1.81.0
cd ${DV_CODE_SNAPSHOT:-$DV_CODE}
CH=${DV_CHAINS:-10 42161 8453 1 56}
R=$DV/runs/rq1; mkdir -p $R
$VENV/bin/python -m experiments.rq1_prepare --root $DV --chains $CH --out $R || exit 1
# full Gigahorse outputs for the labelled codes (B5 reads the TAC; not pruned)
$VENV/bin/python -m pipeline.run_batch --hex-dir $R/hex --out $R/delegavet.jsonl --work $R/work \
  --gigahorse $GIGAHORSE_DIR --jobs ${SLURM_CPUS_PER_TASK:-8} --timeout 600
# primary: grouped stratified 5-fold CV (families never span train and test), 5 seeds
$VENV/bin/python -m baselines.learned_cv --labels $R/labels.csv --hex-dir $R/hex --out $R/b123_cv.jsonl
# secondary robustness row: temporal split
$VENV/bin/python -m baselines.learned --labels $R/labels.csv --hex-dir $R/hex --cutoff ${DV_CUTOFF:-2026-07-01} \
  --out $R/b123.jsonl
$DV/envs/vllm/bin/python -m baselines.b5_llm --names $R/names.txt --work $R/work --out $R/b5.jsonl \
  --gigahorse $GIGAHORSE_DIR
LBL=$R/labels_by_code.csv
{ echo "code_hash,label,sources,addresses,conflict"; for c in $CH; do f=$DV/data/labels/labels_by_code_$c.csv; [ -f $f ] && tail -n +2 $f; done; } > $LBL
RES=""; W=""
for c in $CH; do
  [ -f $DV/runs/chain_$c/results.jsonl ] && RES="$RES $DV/runs/chain_$c/results.jsonl"
  [ -f $DV/data/chains/$c/code/delegates.csv ] && W="$W $DV/data/chains/$c/code/delegates.csv"
done
$VENV/bin/python -m experiments.rq1 --labels $LBL --results $RES --weights $W --baselines $R/b123.jsonl $R/b5.jsonl \
  --out $R/rq1.json
VC=""; for c in $CH; do [ -f $DV/data/labels/labels_by_code_$c.csv ] && VC="$VC $DV/data/labels/labels_by_code_$c.csv"; done
$VENV/bin/python -m experiments.rq1_cv --labels $R/labels.csv --delegavet $R/delegavet.jsonl $RES \
  --vendor-codes $VC --b123 $R/b123_cv.jsonl --b5 $R/b5.jsonl --out $R/rq1_cv.json
