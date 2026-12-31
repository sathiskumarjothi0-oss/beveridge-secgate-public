#!/bin/bash
# Download phase (from the lab app, a timer, or by hand). Runs as the operator's user; privileged steps via seclab-ctl.
# 1 start VM in lab phase (opens a session folder)  2 copy lab/vm into the VM (/opt/seclab/vm)  3 open download phase
# (refused if any lab target runs)  4 run the VM's download.sh  5 copy the VM's records out to the session folder
# 6 ALWAYS close: back to lab phase and stop the VM, even on failure  7 on full success: snapshot "provisioned-<date>".
set -u
LAB="$(cd "$(dirname "$0")/.." && pwd)"
REC=$HOME/seclab-records/_app; mkdir -p $REC; L=$REC/download.log
C="sudo -n /usr/local/sbin/seclab-ctl"
SSH="ssh -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=accept-new -i $HOME/.ssh/seclab_pull"
VMIP=10.200.0.10; RC=1; SES=""
log() { echo "$(date -u +%FT%TZ) $*" | tee -a $L; }
pull_records() {
  [ -n "$SES" ] || return 0
  mkdir -p $HOME/seclab-records/$SES/vm   # only this VM's download-phase folders (session records are pulled by run_session.sh)
  rsync -a -e "$SSH" --include "download-*/***" --exclude "*" root@$VMIP:/var/lib/seclab-vm/records/ $HOME/seclab-records/$SES/vm/ >> $L 2>&1 && log "records copied to ~/seclab-records/$SES/vm"
}
close() {
  pull_records
  log "closing"; $C phase-lab >> $L 2>&1; $C stop >> $L 2>&1; log "closed (lab phase, VM stopped)"
  if [ $RC = 0 ]; then $C snapshot "provisioned-$(date -u +%Y%m%d-%H%M)" >> $L 2>&1 && log "snapshot provisioned taken"; fi
  if [ -n "$SES" ]; then  # readable copies of the lab host's outside capture of the lab bridge for this session's hours
    mkdir -p $HOME/seclab-records/$SES/host/pcap_readable
    for f in $(find /var/lib/seclab/pcap -name 'host-*.pcap' -newer $HOME/seclab-records/$SES/host/environment.txt -o -name 'host-*.pcap' -mmin -70 | sort -u); do
      python3 $LAB/vm/pcap_readable.py $f $HOME/seclab-records/$SES/host/pcap_readable >> $L 2>&1; done; fi
  [ -n "$SES" ] && (cd $HOME/seclab-records/$SES && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS)
}
trap close EXIT
log "download run start (lab code: $LAB, revision $(cat $LAB/../REVISION 2>/dev/null || echo unknown))"
$C start >> $L 2>&1 || { log "start refused"; exit 1; }
SES=$($C status | python3 -c 'import json,sys; print(json.load(sys.stdin)["session"])')
mkdir -p $HOME/seclab-records/$SES/host; cp $LAB/../REVISION $HOME/seclab-records/$SES/host/lab_code_revision.txt 2>/dev/null
for i in $(seq 1 36); do $SSH root@$VMIP true 2>/dev/null && break; sleep 5; done
$SSH root@$VMIP 'mkdir -p /opt/seclab' && rsync -a --delete -e "$SSH" $LAB/vm/ root@$VMIP:/opt/seclab/vm/ >> $L 2>&1 \
  || { log "could not copy lab/vm into the VM"; exit 1; }
$C phase-download >> $L 2>&1 || { log "download phase refused"; exit 1; }
log "download phase open; running download.sh in the VM"
SET=${SECLAB_SET:-dev}; echo $SET > $HOME/seclab-records/$SES/host/target_set.txt   # unseen: sealed-test lab
$SSH -o ServerAliveInterval=30 root@$VMIP "SECLAB_SET=$SET bash /opt/seclab/vm/download.sh" >> $L 2>&1; RC=$?
log "download script exit $RC"
exit $RC
