#!/bin/bash
# Run one OFFLINE lab task (no targets, internet off) in the lab VM, as the operator's user.
#   bash run_task.sh NAME -- COMMAND...      e.g.  bash run_task.sh version-match -- python3 /opt/seclab/vm/version_match.py S-20261125-002510 '$SES'
# For analysis that needs the VM's offline databases (Grype/Trivy, rules, templates) but no running target.
# 1 refuse unless lab phase  2 start VM (opens a session folder)  3 copy lab/vm into the VM  4 isolation checks must ALL
# pass  5 run COMMAND in the VM ('$SES' is replaced by the task's session id; commands should use lab-run so every step
# is recorded)  6 ALWAYS: copy the task's records out, stop the VM, checksum. The host-side packet capture of the lab
# bridge runs as always (outside the VM). No targets, no session recorders: nothing runs that could be observed.
set -u
LAB="$(cd "$(dirname "$0")/.." && pwd)"; NAME=${1:?task name}; shift; [ "${1:-}" = -- ] && shift
L=$HOME/seclab-records/_app/task.log; mkdir -p $(dirname $L)
C="sudo -n /usr/local/sbin/seclab-ctl"; VMIP=10.200.0.10
SSH="ssh -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=accept-new -o ServerAliveInterval=30 -i $HOME/.ssh/seclab_pull"
SES=""
log() { echo "$(date -u +%FT%TZ) [$NAME] $*" | tee -a $L; }
close() {
  if [ -n "$SES" ]; then mkdir -p $HOME/seclab-records/$SES/vm
    rsync -a -e "$SSH" root@$VMIP:/var/lib/seclab-vm/records/$SES/ $HOME/seclab-records/$SES/vm/ >> $L 2>&1 && log "records copied"
  fi
  $C stop >> $L 2>&1; log "VM stopped"
  [ -n "$SES" ] && (cd $HOME/seclab-records/$SES && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS)
}
trap close EXIT
log "task start (lab code revision $(cat $LAB/../REVISION 2>/dev/null))"
[ "$($C status | python3 -c 'import json,sys; print(json.load(sys.stdin)["phase"])')" = lab ] || { log "not in lab phase: refusing"; exit 1; }
$C start >> $L 2>&1 || { log "start refused"; exit 1; }
SES=$($C status | python3 -c 'import json,sys; print(json.load(sys.stdin)["session"])')
cp $LAB/../REVISION $HOME/seclab-records/$SES/host/lab_code_revision.txt 2>/dev/null
echo "$NAME: $*" > $HOME/seclab-records/$SES/host/task.txt
for i in $(seq 1 36); do $SSH root@$VMIP true 2>/dev/null && break; sleep 5; done
rsync -a --delete -e "$SSH" $LAB/vm/ root@$VMIP:/opt/seclab/vm/ >> $L 2>&1 || { log "copy failed"; exit 1; }
CH=$($C checks); echo "$CH" >> $L
echo "$CH" | grep -q '"all_blocked": true' || { log "ISOLATION CHECKS FAILED: task not run"; exit 1; }
log "isolation checks passed; running in VM ($SES): $*"
$SSH root@$VMIP "mkdir -p /var/lib/seclab-vm/records/$SES/commands && date -u +%FT%TZ > /var/lib/seclab-vm/records/$SES/started_utc.txt"
CMD="${*//\$SES/$SES}"
$SSH root@$VMIP "$CMD" 2>&1 | tee -a $L; RC=${PIPESTATUS[0]}
log "task exit $RC"
exit $RC
