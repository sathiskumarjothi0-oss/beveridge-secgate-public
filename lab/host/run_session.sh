#!/bin/bash
# Run one recorded LAB-PHASE session (internet off) on the lab host, as the operator's user.  bash run_session.sh [MINUTES]
# 1 start VM (lab phase; opens a session folder)  2 copy lab/vm into the VM  3 isolation checks must ALL pass
# 4 session.sh start (recorders first, then targets)  5 smoke scans (non-intrusive)  6 keep the session open MINUTES
# (default 0) for viewing  7 ALWAYS: session.sh stop, copy records out, stop VM.
set -u
LAB="$(cd "$(dirname "$0")/.." && pwd)"; MIN=${1:-0}
L=$HOME/seclab-records/_app/session.log; mkdir -p $(dirname $L)
C="sudo -n /usr/local/sbin/seclab-ctl"; VMIP=10.200.0.10
SSH="ssh -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=accept-new -o ServerAliveInterval=30 -i $HOME/.ssh/seclab_pull"
SES=""; STARTED=0; SET=${SECLAB_SET:-dev}   # unseen: sealed-test lab (lab/vm/sets/unseen)
log() { echo "$(date -u +%FT%TZ) $*" | tee -a $L; }
close() {
  [ $STARTED = 1 ] && { log "stopping session"; $SSH root@$VMIP "SECLAB_SET=$SET bash /opt/seclab/vm/session.sh stop $SES" >> $L 2>&1; }
  if [ -n "$SES" ]; then mkdir -p $HOME/seclab-records/$SES/vm
    rsync -a -e "$SSH" root@$VMIP:/var/lib/seclab-vm/records/$SES/ $HOME/seclab-records/$SES/vm/ >> $L 2>&1 && log "records copied"
  fi
  $C stop >> $L 2>&1; log "VM stopped"
  if [ -n "$SES" ]; then  # readable copies of the lab host's outside capture of the lab bridge for this session's hours
    mkdir -p $HOME/seclab-records/$SES/host/pcap_readable
    for f in $(find /var/lib/seclab/pcap -name 'host-*.pcap' -newer $HOME/seclab-records/$SES/host/environment.txt -o -name 'host-*.pcap' -mmin -70 | sort -u); do
      python3 $LAB/vm/pcap_readable.py $f $HOME/seclab-records/$SES/host/pcap_readable >> $L 2>&1; done; fi
  [ -n "$SES" ] && (cd $HOME/seclab-records/$SES && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS)
}
trap close EXIT
log "session run start (lab code revision $(cat $LAB/../REVISION 2>/dev/null))"
[ "$($C status | python3 -c 'import json,sys; print(json.load(sys.stdin)["phase"])')" = lab ] || { log "not in lab phase: refusing"; exit 1; }
$C start >> $L 2>&1 || { log "start refused"; exit 1; }
SES=$($C status | python3 -c 'import json,sys; print(json.load(sys.stdin)["session"])')
cp $LAB/../REVISION $HOME/seclab-records/$SES/host/lab_code_revision.txt 2>/dev/null; echo $SET > $HOME/seclab-records/$SES/host/target_set.txt
for i in $(seq 1 36); do $SSH root@$VMIP true 2>/dev/null && break; sleep 5; done
rsync -a --delete -e "$SSH" $LAB/vm/ root@$VMIP:/opt/seclab/vm/ >> $L 2>&1 || { log "copy failed"; exit 1; }
CH=$($C checks); echo "$CH" >> $L
echo "$CH" | grep -q '"all_blocked": true' || { log "ISOLATION CHECKS FAILED: session not started"; exit 1; }
log "isolation checks passed; starting recorders and targets ($SES)"
$SSH root@$VMIP "SECLAB_SET=$SET bash /opt/seclab/vm/session.sh start $SES" >> $L 2>&1 || { log "session start failed"; exit 1; }
STARTED=1
$SSH root@$VMIP "SECLAB_SET=$SET bash /opt/seclab/vm/scan_smoke.sh $SES" >> $L 2>&1; log "smoke scans exit $?"
[ "$MIN" -gt 0 ] && { log "keeping the session open $MIN min"; sleep $((MIN*60)); }
