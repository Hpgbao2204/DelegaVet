#!/bin/bash
#SBATCH --job-name=dv_zstd
#SBATCH --output=/datastore/%u/delegavet/logs/zstd_%j.out
#SBATCH --error=/datastore/%u/delegavet/logs/zstd_%j.err
#SBATCH --account=uit
#SBATCH --partition=small
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=4
#SBATCH --mem=16G
#SBATCH --time=12:00:00
#SBATCH --gres=gpu:1g.18gb:1
# Lossless zstd of raw export CSVs (chains in DV_CHAINS) that already have their Parquet.
bash /datastore/$USER/delegavet/code/hpc/compress_csv.sh ${DV_CHAINS:?set DV_CHAINS}
