#!/bin/bash
# Remove the SecGate lab from the lab host completely. Run by the operator:  sudo bash teardown_lab_host.sh [--purge-records]
# Deletes the VM (and its snapshots), the bridge, the lab storage pool, the backstop firewall, the capture service, the
# control helper and the sudoers rule. Records in ~/seclab-records (videos, logs, captures, manifests) are KEPT for the
# paper unless --purge-records is given. LXD itself stays installed (remove with: sudo snap remove lxd).
set -u
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
export PATH=/snap/bin:$PATH
. /etc/seclab/site.env 2>/dev/null; OWNER=${SECLAB_OWNER:?/etc/seclab/site.env missing}
OH=$(getent passwd $OWNER | cut -d: -f6)
read -r -p "Delete the SecGate lab VM and all lab host settings? [y/N] " a; [ "$a" = y ] || [ "$a" = Y ] || exit 1
/usr/local/sbin/seclab-ctl kill 2>/dev/null
lxc delete seclab --force 2>/dev/null
lxc network delete seclabbr0 2>/dev/null
lxc storage delete seclab 2>/dev/null
for u in seclab-pcap seclab-docker-user seclab-nft seclab-deadline seclab-revert; do systemctl disable --now $u.service 2>/dev/null; done
rm -f /etc/systemd/system/seclab-*.service; systemctl daemon-reload
iptables -D DOCKER-USER -i seclabbr0 -j ACCEPT 2>/dev/null; iptables -D DOCKER-USER -o seclabbr0 -j ACCEPT 2>/dev/null
nft delete table inet seclab 2>/dev/null
rm -f /etc/sudoers.d/seclab /usr/local/sbin/seclab-ctl; rm -rf /etc/seclab
chattr -a /var/log/seclab/ctl.log 2>/dev/null
mkdir -p $OH/seclab-records/_host_final && cp -a /var/log/seclab /var/lib/seclab/pcap $OH/seclab-records/_host_final/ 2>/dev/null
chown -R $OWNER:$OWNER $OH/seclab-records
rm -rf /var/lib/seclab /var/log/seclab
[ "${1:-}" = --purge-records ] && rm -rf $OH/seclab-records && echo "records purged"
echo "SecGate lab removed. Records kept in ~/seclab-records (unless purged)."
