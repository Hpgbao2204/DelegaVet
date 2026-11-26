#!/bin/bash
# Wake-up watcher for the agent: polls the cluster every POLL seconds and exits (which wakes the agent)
# when any watched job leaves PENDING/RUNNING, or after MAX seconds as a heartbeat.
# Usage: tools/watch.sh "<job ids, space-separated>" [POLL=900] [MAX=5400]
JOBS="$1"; POLL=${2:-900}; MAX=${3:-5400}
PLINK=${PLINK:-"/c/Program Files/PuTTY/plink.exe"}
HOST=${DV_HOST:-dungtrt@hpc.uit.edu.vn}
ids=$(echo $JOBS | tr ' ' ',')
start=$(date +%s)
prev=""
while true; do
  now=$("$PLINK" -batch -agent "$HOST" "bash -lc 'sacct -j $ids -X -n -o JobID%16,State%14 2>/dev/null'" 2>&1 | tr -s ' ' | sort)
  if echo "$now" | grep -qiE "access denied|no supported authentication|FATAL ERROR|Server refused"; then
    echo "WATCH: cluster access failed (Pageant key missing?)"; echo "$now"; exit 2
  fi
  if [ -n "$prev" ] && [ "$now" != "$prev" ]; then
    echo "WATCH: state changed at $(date +%T)"; echo "$now"; exit 0
  fi
  prev="$now"
  if [ $(( $(date +%s) - start )) -ge $MAX ]; then
    echo "WATCH: heartbeat after $MAX s"; echo "$now"; exit 0
  fi
  sleep $POLL
done
