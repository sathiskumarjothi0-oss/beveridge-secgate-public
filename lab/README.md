# SecGate Lab: isolated vulnerability lab on the lab host

Private. Defensive research only: known-vulnerable training targets, run by us, inside a closed lab, never exposed.
Design notes: see the paper on alphaXiv, Section 4.

## 1. What is where

| Path | What | Runs as |
|---|---|---|
| `host/setup_lab_host.sh` | one-time setup on the lab host (LXD, VM, bridge, firewall, capture, helper, sudoers) | operator, `sudo` |
| `host/teardown_lab_host.sh` | removes everything again (records kept unless `--purge-records`) | operator, `sudo` |
| `host/seclab-ctl` | the only privileged entry point (fixed command list, append-only log) | root via one sudoers rule |
| `host/seclab.nft` | backstop firewall, separate nft table, boots **closed** | kernel |
| `host/run_download.sh` | overnight download phase (always closes the lab at the end, also on failure) | operator user (timer) |
| `app/seclab_app.py` | the lab app: control, records, logs (127.0.0.1:8765 on the lab host only) | operator user service |
| `mac/seclab-kill.sh` | emergency stop from a second machine | operator machine |
| `vm/` | everything inside the VM: Docker, targets, scanners, monitoring, video, HTTPS visibility (step 2) | root inside the VM |

## 2. Isolation (four layers)

1. **VM**: LXD virtual machine `seclab`, own kernel, 8 vCPU / 24 GiB / 200 GiB, no GPU, no host folders.
2. **VM network** `seclabbr0` (10.200.0.0/24, IPv4 only): every private range (home network 192.168.0.0/16, the lab host, the
   router, 10/8, 172.16/12, 100.64/10, link-local, multicast) is dropped **always**; internet only in the download phase.
   Nothing from the home network can reach the VM (only connections the lab host itself opens, e.g. SSH, are answered).
3. **Docker internal networks** inside the VM: no gateway, no published ports; targets reach only each other and the scanners.
4. **Backstop + checks**: the `inet seclab` nft table on the lab host drops what is forbidden even if LXD or Docker rules
   change; before every session `seclab-ctl checks` must show router, lab host (bridge and LAN address), internet and DNS
   all unreachable from inside the VM, and all recorders running, or the session does not start.

Phases: **lab** (default, after every boot: internet off) and **download** (internet on for image/package downloads only,
refused while any lab target runs, closes itself after 4 h).

## 3. Stopping: five levels, fastest first

| Level | How | What it does | Affects training? |
|---|---|---|---|
| 1 | App: red **EMERGENCY STOP** button | cuts all lab networking, takes the lab bridge down, force-stops the VM (seconds) | no |
| 2 | lab host terminal: `sudo seclab-ctl kill`  or second machine: `bash mac/seclab-kill.sh` | the same as level 1, without the app | no |
| 3 | lab host terminal: `sudo ip link set seclabbr0 down` then `sudo lxc stop seclab --force` | same effect using the system tools directly (if the helper itself were broken) | no |
| 4 | lab host: turn Wi-Fi off (top-right menu) | the lab host leaves the network; the lab was already closed to it | stops downloads only |
| 5 | Hold the lab host power button / unplug | everything stops | **yes**, last resort |

Automatic stops: the VM stops itself 8 h after a session starts unless extended; the download phase closes after 4 h; after
any reboot the firewall comes up **closed** before LXD starts.

## 5. Backup and recovery

- **VM snapshots** (LXD): `clean-base` is taken by the setup (fresh VM); more from the app (e.g. `provisioned`,
  `before-run-3`). Restore = back to that exact state in seconds (VM stopped, lab phase).
- **Records** are copied *out* of the VM by the lab host every few minutes (the lab cannot change copies), with SHA-256 lists.
- **Code and configuration** live in this repository (git history = every change).
- **Full removal**: `sudo bash host/teardown_lab_host.sh` puts the lab host back as before (records kept).

## 6. Reproducibility (for the paper)

Every session folder `~/seclab-records/S-YYYYMMDD-HHMMSS/` keeps:

| File | Content |
|---|---|
| `host/environment.txt` | kernel, LXD and nft versions, session open time |
| `host/vm_config.yaml`, `host/vm_info.txt`, `host/bridge.yaml` | exact VM and network configuration |
| `host/firewall.nft` | the firewall rules as loaded |
| `host/control_files.sha256` | checksums of the helper and the firewall file actually used |
| `host/checks.jsonl` | every isolation check result |
| `vm/lock/images.lock` (step 2) | every container image by digest (`name@sha256:...`) |
| `vm/lock/tools.txt` (step 2) | scanner and tool versions, vulnerability-database versions and dates |
| `vm/enrichment/` (step 2) | NVD / EPSS / KEV / OSV snapshots used, with download date and SHA-256 |
| `vm/commands/` (step 2) | every agent command (terminal recording + time, command, exit code) |
| `vm/video/`, `vm/pcap/`, `vm/falco/`, `vm/mitm/`, `vm/tls-keys/` (step 2) | video, captures, runtime events, decrypted HTTP(S) flows, TLS session keys |
| `SHA256SUMS` (per folder) | checksums; the app's Records page verifies them live |

Plus the git commit of this repo for the session. Together these allow the same lab, the same targets (by digest), the
same tool versions and the same vulnerability data to be rebuilt later. Records are private (they contain the labs' fake
secrets); the paper describes them, a showcase video is made separately with the operator's go.

## 7. Incident log

- **2026-11-24 11:20 GMT, first setup run: backstop firewall did not load.** Cause: a syntax error in `host/seclab.nft`
  (a one-line chain without a separator before `}`). The VM's first boot (fresh Ubuntu, no lab targets) therefore ran
  without the lab rules. Host-side capture of that boot (`/var/lib/seclab/pcap/host-20261124-112024.pcap`, 72 packets):
  no traffic to the home network (192.168.0.0/16); internet contacts only to Canonical (api.snapcraft.io,
  entropy.ubuntu.com: normal Ubuntu first-boot check-ins). No harm. The `clean-base` snapshot is that fresh VM.
  Fixes: firewall file corrected and validated by loading it in a sandbox on the lab host (`unshare -rn nft -f`); seclab-ctl
  now fails closed (no firewall -> lab bridge down, VM stopped, start refused; any failed gate change -> bridge down);
  setup stops if the firewall does not load and never boots the VM without it.
