#!/bin/bash
#SBATCH --job-name=dv_probe_gpu
#SBATCH --output=/datastore/%u/delegavet/test/%j_gpu.out
#SBATCH --error=/datastore/%u/delegavet/test/%j_gpu.err
#SBATCH --account=uit
#SBATCH --partition=small
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=16
#SBATCH --mem=64G
#SBATCH --time=00:10:00
#SBATCH --gres=gpu:1g.18gb:1
bash /datastore/$USER/delegavet/test/probe_body.sh
