#!/bin/bash
# Probes run inside a Slurm job (no installs).
echo "== host";      hostname
echo "== nproc";     nproc; echo "SLURM_CPUS_PER_TASK=$SLURM_CPUS_PER_TASK SLURM_MEM_PER_NODE=$SLURM_MEM_PER_NODE"
echo "== free";      free -g
echo "== ulimit";    ulimit -a
echo "== gpu";       nvidia-smi 2>&1 | head -25; nvidia-smi -L 2>&1
echo "== disk";      df -h /datastore/$USER /tmp $HOME 2>&1
echo "== tools";     python3 --version 2>&1; gcc --version 2>&1 | head -1; cmake --version 2>&1 | head -1
for t in conda apptainer singularity docker module git curl; do printf "%s: " $t; command -v $t || echo missing; done
echo "== net";       for u in https://github.com https://eth.llamarpc.com https://pypi.org/simple/pip/; do
                       printf "%s -> " $u; curl -s -o /dev/null -m 10 -w "%{http_code}\n" $u || echo FAIL; done
echo "== done"
