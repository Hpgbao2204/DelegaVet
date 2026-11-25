#!/bin/bash
#SBATCH --job-name=dv_probe_gpu
#SBATCH --output=/datastore/%u/delegavet/test/%j_gpu.out
#SBATCH --error=/datastore/%u/delegavet/test/%j_gpu.err
#SBATCH --account=uit
#SBATCH --partition=small
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=4
#SBATCH --mem=32G
#SBATCH --time=00:10:00
#SBATCH --gres=gpu:1g.18gb:1
bash /datastore/$USER/delegavet/test/probe_body.sh
