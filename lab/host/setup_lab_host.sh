#!/bin/bash
# One-time host setup for the SecGate isolated lab on the lab host. Run by the operator:  sudo bash setup_lab_host.sh
# Read it first. It changes only lab-specific things and asks before doing anything:
#   1. installs LXD (snap) and initialises it minimally if needed
#   2. creates bridge seclabbr0 (10.200.0.1/24, IPv4 only, NAT for the download phase only; IPv6 off)
#   3. installs the backstop firewall (separate nft table "inet seclab"; boots CLOSED = lab phase)
#   4. lets Docker on the host forward for seclabbr0 (Docker's FORWARD DROP would otherwise break the download phase;
#      the seclab table still drops everything forbidden)
#   5. creates VM "seclab": Ubuntu 24.04, 8 vCPU, 24 GiB RAM, 200 GiB disk, NO GPU, NO host folders, fixed IP 10.200.0.10,
#      SSH by key only (the operator key and the lab host record-pull key), password login off
#   6. host-side packet capture of seclabbr0 (outside the VM; hourly files)
#   7. installs /usr/local/sbin/seclab-ctl (root-owned) + one sudoers rule allowing the operator (site.env) to run ONLY that file
#   8. snapshot "clean-base" of the fresh VM (backup to roll back to)
# Undo everything: sudo bash teardown_lab_host.sh  (records in ~/seclab-records are kept unless --purge-records).
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
HERE="$(cd "$(dirname "$0")" && pwd)"
[ -r "$HERE/site.env" ] || { echo "fill in $HERE/site.env first (template: site.env.example)"; exit 1; }
. "$HERE/site.env"
OWNER=${SECLAB_OWNER:?}; VM=seclab; BR=seclabbr0; VMIP=10.200.0.10
export PATH=/snap/bin:$PATH
echo "This sets up the SecGate lab (see the header of this file). Nothing outside the lab is changed."
read -r -p "Continue? [y/N] " a; [ "$a" = y ] || [ "$a" = Y ] || exit 1
step() { echo; echo "== $*"; }

step "1. LXD"
snap list lxd >/dev/null 2>&1 || snap install lxd --channel=5.21/stable
lxd waitready --timeout 120
lxc storage show default >/dev/null 2>&1 || lxd init --minimal
lxc storage show seclab >/dev/null 2>&1 || lxc storage create seclab dir

step "2. Bridge $BR"
lxc network show $BR >/dev/null 2>&1 || lxc network create $BR ipv4.address=10.200.0.1/24 ipv4.nat=true ipv4.dhcp=true \
  ipv6.address=none ipv4.firewall=false ipv6.firewall=false

step "3. Backstop firewall (boots closed)"
install -d -m 755 /etc/seclab /var/lib/seclab /var/log/seclab /var/lib/seclab/pcap
install -m 644 "$HERE/seclab.nft" /etc/seclab/seclab.nft
install -m 644 "$HERE/site.env" /etc/seclab/site.env
cat > /etc/systemd/system/seclab-nft.service <<'EOF'
[Unit]
Description=SecGate lab backstop firewall (lab phase by default)
Before=snap.lxd.daemon.service network-pre.target
Wants=network-pre.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /etc/seclab/seclab.nft
ExecStartPost=/bin/sh -c 'echo lab > /var/lib/seclab/phase'
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload; systemctl enable seclab-nft.service; systemctl restart seclab-nft.service || true
if ! nft list chain inet seclab forward >/dev/null 2>&1; then
  echo "STOP: the backstop firewall did not load (see: journalctl -u seclab-nft). Nothing else is set up."; exit 1
fi
echo "backstop firewall loaded (lab phase: closed)"

step "4. Docker forwarding for $BR (only if Docker is active)"
if systemctl is-active --quiet docker; then
  cat > /etc/systemd/system/seclab-docker-user.service <<'EOF'
[Unit]
Description=Let Docker's FORWARD chain pass seclabbr0 (the seclab nft table still enforces the lab rules)
After=docker.service
Requires=docker.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c 'iptables -C DOCKER-USER -i seclabbr0 -j ACCEPT 2>/dev/null || iptables -I DOCKER-USER -i seclabbr0 -j ACCEPT; iptables -C DOCKER-USER -o seclabbr0 -j ACCEPT 2>/dev/null || iptables -I DOCKER-USER -o seclabbr0 -j ACCEPT'
[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload; systemctl enable --now seclab-docker-user.service
fi

step "5. VM $VM"
if ! lxc info $VM >/dev/null 2>&1; then
  keys=$(sed 's/^/      /' "$HERE/keys/operator.pub" "$HERE/keys/host_pull.pub")
  cat > /var/lib/seclab/cloud-init.yaml <<EOF
#cloud-config
ssh_pwauth: false
disable_root: false
write_files:
  - path: /root/.ssh/authorized_keys
    permissions: "0600"
    content: |
$keys
  - path: /etc/ssh/sshd_config.d/10-seclab.conf
    content: |
      PasswordAuthentication no
      PermitRootLogin prohibit-password
runcmd:
  - systemctl restart ssh
EOF
  lxc init ubuntu:24.04 $VM --vm -s seclab -n $BR -c limits.cpu=8 -c limits.memory=24GiB -d root,size=200GiB \
    -c security.secureboot=false -c user.user-data="$(cat /var/lib/seclab/cloud-init.yaml)"
  lxc config device set $VM eth0 ipv4.address=$VMIP
fi

step "6. Host-side packet capture of $BR"
cat > /etc/systemd/system/seclab-pcap.service <<EOF
[Unit]
Description=SecGate lab: capture all traffic crossing seclabbr0 (outside the VM; hourly files)
After=snap.lxd.daemon.service
[Service]
ExecStartPre=/bin/sh -c 'until ip link show $BR >/dev/null 2>&1; do sleep 2; done'
ExecStart=/usr/bin/tcpdump -n -i $BR -s 0 -G 3600 -w /var/lib/seclab/pcap/host-%%Y%%m%%d-%%H%%M%%S.pcap -Z $OWNER
Restart=always
RestartSec=5
[Install]
WantedBy=multi-user.target
EOF
command -v tcpdump >/dev/null || apt-get install -y tcpdump
chown $OWNER:$OWNER /var/lib/seclab/pcap
systemctl daemon-reload; systemctl enable --now seclab-pcap.service

step "7. Control helper + narrow sudoers rule"
install -o root -g root -m 755 "$HERE/seclab-ctl" /usr/local/sbin/seclab-ctl
if [ ! -e /var/log/seclab/ctl.log ]; then  # first run only: once append-only, the log cannot be changed (by design)
  touch /var/log/seclab/ctl.log; chmod 644 /var/log/seclab/ctl.log; chattr +a /var/log/seclab/ctl.log 2>/dev/null || true
fi
echo "$OWNER ALL=(root) NOPASSWD: /usr/local/sbin/seclab-ctl" > /etc/sudoers.d/seclab
chmod 440 /etc/sudoers.d/seclab; visudo -c -f /etc/sudoers.d/seclab
install -d -o $OWNER -g $OWNER /home/$OWNER/seclab-records
loginctl enable-linger $OWNER  # the lab app (a user service) keeps running when the operator is logged out

step "8. First boot (lab phase; image comes from the host's LXD download, not through the VM) + clean-base snapshot"
/usr/local/sbin/seclab-ctl phase-lab >/dev/null
nft list chain inet seclab forward >/dev/null 2>&1 || { echo "STOP: firewall missing, VM not started"; exit 1; }
if ! lxc info $VM 2>/dev/null | grep -q "clean-base"; then
  lxc start $VM; echo "waiting for cloud-init in the VM ..."
  for i in $(seq 1 90); do lxc exec $VM -- cloud-init status 2>/dev/null | grep -qE "done|error" && break; sleep 5; done
  lxc exec $VM -- cloud-init status || true
  lxc stop $VM --timeout 60 || lxc stop $VM --force
  lxc snapshot $VM clean-base
fi

step "Done"
/usr/local/sbin/seclab-ctl status
echo "Lab is installed, CLOSED (lab phase) and stopped. Emergency stop at any time:  sudo seclab-ctl kill"
echo "Revoke the agent's control of the lab at any time:  sudo rm /etc/sudoers.d/seclab"
