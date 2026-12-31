#!/bin/bash
# SecGate lab scan set v2, inside the VM, LAB PHASE only. NON-INTRUSIVE: image scans and static code / IaC scans (offline
# databases and rules), service/version detection, Nuclei with intrusive/dos/fuzz/brute-force/rce templates EXCLUDED, no
# out-of-band callbacks, rate-limited and time-capped, ZAP passive baseline. Targets: the lab's own containers on
# 172.28.0.0/24 and the source code cloned in the download phase only.   bash scan_smoke.sh SESSION_ID
# v2.2 (2026-11-25): Nuclei direct to the targets, not through the proxy (session 3: the full-detail proxy log slowed it
#   from 114 to 19 requests/s; all targets are plain HTTP, so the lab packet capture holds every request anyway); the
#   browser viewer and ZAP still go through the proxy. Templates tagged rce/oast/intrusive stay excluded: under the
#   no-exploit rule the headline CVEs are shown by version evidence (nmap -sV), not by active proof.
# v2.1 (2026-11-24): proxy open-file limit raised, Nuclei -c 10 -rl 60 with progress stats, proxy health recorded.
# v2 (2026-11-24): native ARM64 CVE targets; code/IaC layer (Semgrep, Gitleaks, Checkov, Trivy config); Nuclei capped.
set -u
S=$1; O=/var/lib/seclab-vm/records/$S/scans; mkdir -p $O; chmod 777 $O
RUNC=/opt/seclab/vm/lab-run; C=/var/lib/seclab-vm/cache; SRC=/var/lib/seclab-vm/src; NET="--network seclab_labnet"
DOCK="-v /var/run/docker.sock:/var/run/docker.sock"
IPS="172.28.0.11 172.28.0.12 172.28.0.13 172.28.0.14 172.28.0.21 172.28.0.22 172.28.0.23 172.28.0.24 172.28.0.25"
URLS="http://172.28.0.11:3000 http://172.28.0.12:8080 http://172.28.0.13 http://172.28.0.21:8080 http://172.28.0.22:8983 http://172.28.0.23 http://172.28.0.24"
echo "waiting for the apps to start (90 s)"; sleep 90
IMAGES=/opt/seclab/vm/images.txt; APPS="juice-shop webgoat nodegoat dvwa"; IACS="terragoat cfngoat kubernetes-goat"
ZAP_NAME=juice-shop; ZAP_URL=http://172.28.0.11:3000
SET=${SECLAB_SET:-dev}; [ $SET = dev ] || . /opt/seclab/vm/sets/$SET/scan.env   # unseen lab: its addresses and inputs
echo $SET > $O/target_set.txt
printf '%s\n' $URLS > $O/urls.txt
# --- layer: dependencies / container images
for img in $(awk '$1=="target"{print $2}' $IMAGES); do
  n=$(echo $img | tr '/:' '__')
  $RUNC $S trivy-$n docker run --rm $DOCK -v $C/trivy:/root/.cache/trivy -v $O:/out aquasec/trivy:latest image \
     --skip-db-update --skip-java-db-update --offline-scan --scanners vuln --format json -o /out/trivy-$n.json $img
  $RUNC $S grype-$n docker run --rm $DOCK -e GRYPE_DB_CACHE_DIR=/cache -e GRYPE_DB_AUTO_UPDATE=false \
     -e GRYPE_CHECK_FOR_APP_UPDATE=false -v $C/grype:/cache -v $O:/out anchore/grype:latest docker:$img -o json --file /out/grype-$n.json
done
# --- layer: code (static, offline rules) and secrets
for app in $APPS; do
  [ -d $SRC/$app ] || continue
  $RUNC $S semgrep-$app docker run --rm --network none -v $SRC:/src:ro -v $O:/out semgrep/semgrep:latest semgrep scan \
     --metrics=off --disable-version-check --config /src/semgrep-rules/javascript --config /src/semgrep-rules/java \
     --config /src/semgrep-rules/php --json -o /out/semgrep-$app.json /src/$app
  $RUNC $S gitleaks-$app docker run --rm --network none -v $SRC:/src:ro -v $O:/out zricethezav/gitleaks:latest dir /src/$app \
     --report-format json --report-path /out/gitleaks-$app.json --exit-code 0
done
# --- layer: cloud configuration (IaC, static; nothing deployed)
for iac in $IACS; do
  [ -d $SRC/$iac ] || continue
  $RUNC $S checkov-$iac docker run --rm --network none -v $SRC:/src:ro -v $O:/out bridgecrew/checkov:latest -d /src/$iac \
     --skip-download --quiet -o json --output-file-path /out/checkov-$iac --soft-fail
  $RUNC $S trivyconfig-$iac docker run --rm --network none -v $C/trivy:/root/.cache/trivy -v $SRC:/src:ro -v $O:/out \
     aquasec/trivy:latest config --skip-check-update --format json -o /out/trivyconfig-$iac.json /src/$iac
done
# --- layer: hosts / services (lab addresses only)
$RUNC $S nmap nmap -sT -sV -Pn -p 1-10000 -T4 -oX $O/nmap.xml -oN $O/nmap.txt $IPS
$RUNC $S nuclei timeout 45m docker run --rm $NET -v $C/nuclei:/root/nuclei-templates -v $O:/out projectdiscovery/nuclei:latest \
   -l /out/urls.txt -t /root/nuclei-templates -duc -ni -etags intrusive,dos,fuzz,bruteforce,rce,oast \
   -tags cve,misconfig,exposure,tech,panel,config -rl 150 -c 25 -timeout 3 -retries 0 \
   -jsonl -o /out/nuclei.jsonl -stats -si 60 -nc
# proxy health during the web scans (session 2: the proxy ran out of open files and Nuclei silently found nothing)
PE=$(docker logs seclab-mitm-1 2>&1 | grep -c 'Too many open files'); echo "proxy_errors_too_many_open_files=$PE" | tee $O/proxy_health.txt
# ZAP baseline: one target (dev, unseen) or every NAME=URL in ZAP_TARGETS (H5 decoys, 2026-11-30)
for zt in ${ZAP_TARGETS:-$ZAP_NAME=$ZAP_URL}; do
  zn=${zt%%=*}; zu=${zt#*=}
  $RUNC $S zap-$zn docker run --rm $NET -v $O:/zap/wrk:rw zaproxy/zap-stable:latest zap-baseline.py \
     -t $zu -m 3 -J zap-$zn.json -r zap-$zn.html -I
done
echo "scan set v2 done"
