#!/bin/bash
# SecGate lab, inside the VM: DOWNLOAD PHASE provisioning. Runs as root in the VM, started by
# host/run_download.sh after seclab-ctl has opened the download phase (internet on; home network and the lab host stay
# blocked by the lab host's firewall). Safe to re-run: every step is idempotent.
#
# Installs: Docker + compose, qemu x86 emulation, Falco (runtime events), tcpdump, asciinema (command recording),
#   Xvfb + tmux + xterm + ffmpeg (dashboard video), nmap, Playwright + Chromium (pictures of the apps),
#   eCapture (TLS plaintext capture for TLS-checking scans).
# Pulls: every image in images.txt; source code in sources.txt (pinned by commit); vulnerability databases (Trivy, Grype, Nuclei templates); enrichment (CISA KEV,
#   FIRST EPSS).
# Starts NO target. Records (for reproducibility) to /var/lib/seclab-vm/records/download-<UTC time>/:
#   lock/images.lock     name -> name@sha256 digest actually pulled (+ platform)
#   lock/tools.txt       versions of every tool and database, with dates
#   lock/apt-packages.txt  dpkg list after provisioning
#   enrichment/          KEV / EPSS files + download time + SHA-256
#   steps.jsonl          every step: name, ok/fail, seconds;   summary.json;   SHA256SUMS
set -u
export DEBIAN_FRONTEND=noninteractive
HERE=/opt/seclab/vm
SET=${SECLAB_SET:-dev}   # unseen = sealed-test lab (sets/unseen/): its targets and sources only, nothing else updated
IMAGES=$HERE/images.txt; SOURCES=$HERE/sources.txt
[ $SET = dev ] || { IMAGES=$HERE/sets/$SET/images.txt; SOURCES=$HERE/sets/$SET/sources.txt; COMPOSEF=$HERE/sets/$SET/targets.yml; }
TS=$(date -u +%Y%m%d-%H%M%S)
OUT=/var/lib/seclab-vm/records/download-$TS$([ "$SET" = dev ] || echo "-$SET")
CACHE=/var/lib/seclab-vm/cache
mkdir -p $OUT/lock $OUT/enrichment $CACHE/trivy $CACHE/grype $CACHE/nuclei
STEPS=$OUT/steps.jsonl; FAILS=0
log() { echo "$(date -u +%FT%TZ) $*"; }
step() {  # step NAME CMD... : run, time it, record ok/fail; failures are recorded, not fatal (summary shows them)
  local n=$1; shift; local t0=$(date +%s); log "== $n"
  if "$@" > $OUT/step-$n.log 2>&1; then r=ok; else r=fail; FAILS=$((FAILS+1)); tail -5 $OUT/step-$n.log; fi
  echo "{\"step\": \"$n\", \"result\": \"$r\", \"seconds\": $(( $(date +%s) - t0 ))}" >> $STEPS; log "   $r"
}

apt_base() {
  echo "wireshark-common wireshark-common/install-setuid boolean false" | debconf-set-selections
  apt-get update && apt-get install -y --no-install-recommends tshark git ca-certificates curl gnupg jq rsync tcpdump nmap \
    asciinema tmux xterm xvfb ffmpeg x11-utils xdotool python3-venv python3-pip netcat-openbsd libatomic1 \
    docker.io docker-compose-v2 qemu-user-static binfmt-support
}
docker_setup() {
  mkdir -p /etc/docker
  # own address pool far from 10.200.0.0/24; logs kept as json files (pulled into records)
  echo '{"default-address-pools":[{"base":"172.27.0.0/16","size":24}],"log-driver":"json-file","log-opts":{"max-size":"50m","max-file":"5"}}' > /etc/docker/daemon.json
  systemctl enable docker && systemctl restart docker && docker info >/dev/null
  update-binfmts --enable qemu-x86_64 2>/dev/null; [ -e /proc/sys/fs/binfmt_misc/qemu-x86_64 ]
}
falco_install() {  # Falco runs as a container (image pinned by digest in images.lock; modern eBPF probe, no kernel module)
  docker pull -q falcosecurity/falco:latest >/dev/null && docker run --rm falcosecurity/falco:latest falco --version | head -3
}
playwright_install() {
  [ -x /opt/seclab/venv/bin/python ] || python3 -m venv /opt/seclab/venv
  /opt/seclab/venv/bin/pip install -q --upgrade pip playwright && /opt/seclab/venv/bin/playwright install --with-deps chromium &&
  /opt/seclab/venv/bin/pip freeze > $OUT/lock/python-venv.txt
}
ecapture_install() {
  command -v ecapture >/dev/null && return 0
  local url; url=$(curl -fsSL https://api.github.com/repos/gojue/ecapture/releases/latest | jq -r '.assets[].browser_download_url' | grep -E 'linux-arm64\.tar\.gz$' | head -1)
  [ -n "$url" ] || return 1
  echo "$url" > $OUT/lock/ecapture_url.txt
  curl -fsSL "$url" -o /tmp/ecapture.tgz && sha256sum /tmp/ecapture.tgz > $OUT/lock/ecapture.sha256
  mkdir -p /tmp/ecap && tar -xzf /tmp/ecapture.tgz -C /tmp/ecap && install -m 755 "$(find /tmp/ecap -type f -name ecapture | head -1)" /usr/local/bin/ecapture
}
pull_images() {
  local bad=0
  : > $OUT/lock/images.lock
  grep -vE '^\s*(#|$)' $IMAGES | while read -r role img plat; do
    local p=""; [ "$plat" = amd64 ] && p="--platform linux/amd64"
    if docker pull -q $p "$img" >/dev/null; then
      d=$(docker image inspect "$img" --format '{{index .RepoDigests 0}}'); a=$(docker image inspect "$img" --format '{{.Os}}/{{.Architecture}}')
      echo "$role $img $d $a" >> $OUT/lock/images.lock; echo "pulled $img -> $d ($a)"
    else echo "FAILED $img" | tee -a $OUT/lock/images.failed; fi
  done
  [ ! -s $OUT/lock/images.failed ]
}
sources() {  # code + IaC sources for static scanning, pinned by commit
  local bad=0 d=/var/lib/seclab-vm/src; mkdir -p $d; : > $OUT/lock/sources.lock
  while read -r n url; do
    [ -d $d/$n/.git ] && git -C $d/$n pull -q --depth 1 || git clone -q --depth 1 "$url" $d/$n || { echo "FAILED $n"; bad=1; continue; }
    echo "$n $url $(git -C $d/$n rev-parse HEAD) $(git -C $d/$n log -1 --format=%cI)" >> $OUT/lock/sources.lock
  done < <(grep -vE '^\s*(#|$)' $SOURCES)
  return $bad
}
vuln_dbs() {
  docker run --rm -v $CACHE/trivy:/root/.cache/trivy aquasec/trivy:latest image --download-db-only &&
  docker run --rm -v $CACHE/trivy:/root/.cache/trivy aquasec/trivy:latest image --download-java-db-only &&
  docker run --rm -e GRYPE_DB_CACHE_DIR=/cache -v $CACHE/grype:/cache anchore/grype:latest db update &&
  docker run --rm -v $CACHE/nuclei:/root/nuclei-templates projectdiscovery/nuclei:latest -ut -ud /root/nuclei-templates
}
enrichment() {
  local e=$OUT/enrichment ok=0
  curl -fsSL https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json -o $e/kev.json || ok=1
  curl -fsSL https://epss.empiricalsecurity.com/epss_scores-current.csv.gz -o $e/epss.csv.gz ||
    curl -fsSL https://epss.cyentia.com/epss_scores-current.csv.gz -o $e/epss.csv.gz || ok=1
  date -u +%FT%TZ > $e/downloaded_utc.txt; (cd $e && sha256sum kev.json epss.csv.gz > SHA256 2>/dev/null)
  mkdir -p $CACHE/enrichment && cp -a $e/. $CACHE/enrichment/   # the lab-phase sessions read this copy
  return $ok
}
versions() {
  { echo "recorded_utc: $(date -u +%FT%TZ)"; echo "vm_kernel: $(uname -r)"; echo "vm_arch: $(uname -m)"
    . /etc/os-release; echo "vm_os: $PRETTY_NAME"
    echo "docker: $(docker version --format '{{.Server.Version}}' 2>&1)"; echo "compose: $(docker compose version --short 2>&1)"
    echo "falco: $(docker run --rm falcosecurity/falco:latest falco --version 2>&1 | head -1)"; echo "tcpdump: $(tcpdump --version 2>&1 | head -1)"
    echo "nmap: $(nmap --version 2>&1 | head -1)"; echo "asciinema: $(asciinema --version 2>&1)"
    echo "tshark: $(tshark --version 2>&1 | head -1)"; echo "git: $(git --version)"
    for i in semgrep/semgrep zricethezav/gitleaks bridgecrew/checkov; do echo "$i: $(docker image inspect $i:latest --format '{{index .RepoDigests 0}}' 2>&1)"; done
    echo "ffmpeg: $(ffmpeg -version 2>&1 | head -1)"; echo "qemu: $(qemu-x86_64-static --version 2>&1 | head -1)"
    echo "playwright: $(/opt/seclab/venv/bin/playwright --version 2>&1)"; echo "ecapture: $(ecapture -v 2>&1 | head -1)"
    echo "trivy: $(docker run --rm -v $CACHE/trivy:/root/.cache/trivy aquasec/trivy:latest version 2>&1 | tr '\n' ' ')"
    echo "grype: $(docker run --rm -e GRYPE_DB_CACHE_DIR=/cache -v $CACHE/grype:/cache anchore/grype:latest db status 2>&1 | tr '\n' ' ')"
    echo "nuclei: $(docker run --rm projectdiscovery/nuclei:latest -version 2>&1 | tail -2 | tr '\n' ' ')"
    echo "nuclei_templates: $(find $CACHE/nuclei -name '*.yaml' | wc -l) templates, version $(cat $CACHE/nuclei/.version 2>/dev/null || jq -r .tag_name $CACHE/nuclei/.release 2>/dev/null || echo unrecorded), dir sha256 $(find $CACHE/nuclei -name '*.yaml' -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum | cut -c1-16)"
  } > $OUT/lock/tools.txt 2>&1
  dpkg-query -W -f='${Package} ${Version} ${Architecture}\n' > $OUT/lock/apt-packages.txt
}

log "download phase provisioning ($SET) -> $OUT"; echo $SET > $OUT/target_set.txt
if [ $SET = dev ]; then
step apt_base apt_base
step docker_setup docker_setup
step falco falco_install
step playwright playwright_install
step ecapture ecapture_install
step pull_images pull_images
step sources sources
step vuln_dbs vuln_dbs
step enrichment enrichment
else  # same scanners, databases, rules and KEV/EPSS snapshot as development: only the set's targets and sources
step pull_images pull_images
step sources sources
fi
step versions versions
# Lab compose file must resolve with the pulled images (no network needed)
step compose_check docker compose -f ${COMPOSEF:-$HERE/compose/targets.yml} config -q
echo "{\"finished_utc\": \"$(date -u +%FT%TZ)\", \"failed_steps\": $FAILS, \"targets_started\": 0}" > $OUT/summary.json
(cd $OUT && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS)
log "done: $FAILS failed step(s); records in $OUT"
[ $FAILS = 0 ]
