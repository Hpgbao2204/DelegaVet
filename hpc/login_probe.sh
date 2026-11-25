#!/bin/bash
# Light commands for the login node only.
hostname; df -h /datastore/$USER; quota -s 2>/dev/null; sinfo -s
sacctmgr show assoc user=$USER format=account,partition,maxtres,maxwall,grptres,maxjobs,maxsubmit -P 2>/dev/null
scontrol show partition 2>/dev/null | grep -E "PartitionName|MaxTime|MaxNodes|TRES|DefMemPerCPU|MaxMemPer"
module avail 2>&1 | head -50
which conda apptainer singularity docker python3 gcc cmake git curl 2>&1
