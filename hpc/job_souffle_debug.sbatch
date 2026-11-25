#!/bin/bash
#SBATCH --job-name=dv_sdbg
#SBATCH --output=/datastore/%u/delegavet/logs/sdbg_%j.out
#SBATCH --error=/datastore/%u/delegavet/logs/sdbg_%j.out
#SBATCH --account=uit
#SBATCH --partition=large
#SBATCH --ntasks=1
#SBATCH --cpus-per-task=16
#SBATCH --mem=64G
#SBATCH --time=01:00:00
#SBATCH --gres=gpu:3g.71gb:1
# Compile one Gigahorse Datalog program by hand to see the Souffle/g++ error.
source /datastore/$USER/delegavet/code/hpc/env.sh
module load boost/1.81.0
cd $GIGAHORSE_DIR
F=${DV_DL:-clientlib/function_inliner.dl}
mkdir -p /tmp/sdbg_$SLURM_JOB_ID
souffle --version | sed -n 3p
time souffle -c -o /tmp/sdbg_$SLURM_JOB_ID/prog -L souffle-addon -lfunctors -j 16 -M "" $F 2>&1 | head -60
