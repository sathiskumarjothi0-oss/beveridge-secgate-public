#!/bin/bash
# SecGate lab, inside the VM: record a LAB-PHASE session (internet off). Runs as root in the VM, driven by
# host/run_session.sh.   bash session.sh start SESSION_ID | stop SESSION_ID | status
#
# start: refuses unless the internet is unreachable from the VM; then starts, in this order, every recorder and only
#   then the targets:
#   pcap/lab.pcap            tcpdump of the Docker lab network (seclab-lab bridge): every packet between containers;
#                            at stop also lab.summary.md / .timeline.txt / .http.txt / .connections.csv (readable)
#   falco/events.jsonl       Falco runtime events (container activity: shells, file writes, network, privileges)
#   mitm/flows.mitm + mitm/mitm.log   every HTTP(S) request/response through the lab proxy, contents in full
#                            (lab-only CA in /var/lib/seclab-vm/ca, never leaves the lab)
#   commands/                every agent command: commands.jsonl (time, name, command, exit code), <name>.log, <name>.cast
#   video/session.mp4        screen recording of virtual display :99 (1920x1080): LEFT live dashboard (Falco events,
#                            network flows, proxy contents, commands, containers), RIGHT a browser showing each app
#   screens/                 browser screenshot of each app every cycle (pictures of the apps)
#   docker/                  container list, image digests, container logs at stop
# stop: stops targets, then recorders (video finalised), writes manifest.json and SHA256SUMS.
set -u
CMD=${1:-status}; SES=${2:-}
HERE=/opt/seclab/vm; R=/var/lib/seclab-vm/records; CA=/var/lib/seclab-vm/ca; RUN=/run/seclab
SET=${SECLAB_SET:-dev}; CF=$HERE/compose/targets.yml; [ $SET = dev ] || CF=$HERE/sets/$SET/targets.yml   # unseen: sets/unseen/
COMPOSE="docker compose -f $CF"
die() { echo "ERROR: $*" >&2; exit 1; }
[ -n "$SES" ] || [ "$CMD" = status ] || die "session id needed"
OUT=$R/$SES; export SECLAB_OUT=$OUT SECLAB_CA=$CA DISPLAY=:99
mkdir -p $RUN

internet_off() { ! timeout 5 bash -c 'echo > /dev/tcp/1.1.1.1/443' 2>/dev/null && ! getent hosts example.com >/dev/null 2>&1; }
bg() { local n=$1; shift; nohup "$@" > $OUT/recorders/$n.log 2>&1 & echo $! > $RUN/$n.pid; }

start() {
  internet_off || die "internet reachable from the VM: not in lab phase, refusing to start"
  mkdir -p $OUT/{pcap,falco,mitm,commands,video,screens,docker,recorders} $CA; chmod 777 $OUT/mitm $OUT/screens
  date -u +%FT%TZ > $OUT/started_utc.txt; echo $SET > $OUT/target_set.txt
  # lab-only CA (made once, offline); mitmproxy image runs as the operator of its conf dir
  [ -s $CA/mitmproxy-ca-cert.pem ] || { chown 1000:1000 $CA; timeout 20 docker run --rm -v $CA:/home/mitmproxy/.mitmproxy mitmproxy/mitmproxy:latest mitmdump --listen-port 1 >/dev/null 2>&1; }
  sha256sum $CA/mitmproxy-ca-cert.pem > $OUT/mitm/lab_ca_cert.sha256 2>/dev/null
  # network first (so the bridge exists for the capture), then recorders, then targets
  docker network inspect seclab_labnet >/dev/null 2>&1 || $COMPOSE up --no-start >/dev/null 2>&1
  for i in $(seq 1 10); do ip link show seclab-lab >/dev/null 2>&1 && break; sleep 1; done
  bg pcap tcpdump -n -i seclab-lab -s 0 -U -w $OUT/pcap/lab.pcap
  docker rm -f seclab-falco >/dev/null 2>&1
  docker run -d --name seclab-falco --privileged --label seclab.role=monitor \
    -v /var/run/docker.sock:/host/var/run/docker.sock -v /proc:/host/proc:ro -v /etc:/host/etc:ro \
    -v /sys/kernel/tracing:/sys/kernel/tracing:ro -v $OUT/falco:/out falcosecurity/falco:latest \
    falco -o engine.kind=modern_ebpf -o json_output=true -o file_output.enabled=true \
    -o file_output.filename=/out/events.jsonl -o file_output.keep_alive=true -o webserver.enabled=false > $OUT/recorders/falco.id
  touch $OUT/falco/events.jsonl $OUT/commands/commands.log
  $COMPOSE --profile session up -d mitm > $OUT/recorders/mitm.up 2>&1
  bg mitmlog docker logs -f seclab-mitm-1
  # display, dashboard (left), recorder
  bg xvfb Xvfb :99 -screen 0 1920x1080x24 -nolisten tcp; sleep 2
  tmux kill-session -t dash 2>/dev/null
  tmux new-session -d -s dash -x 136 -y 71 "bash $HERE/dash.sh header $SES"
  tmux split-window -t dash -v -l 14 "bash $HERE/dash.sh falco $OUT"
  tmux split-window -t dash -v -l 12 "bash $HERE/dash.sh flows $OUT"
  tmux split-window -t dash -v -l 12 "bash $HERE/dash.sh mitm $OUT"
  tmux split-window -t dash -v -l 10 "bash $HERE/dash.sh commands $OUT"
  tmux select-layout -t dash even-vertical; tmux set -t dash status off
  bg xterm xterm -geometry 136x71+0+0 -fa 'DejaVu Sans Mono' -fs 9 -bg black -fg '#d0d0d0' -T dashboard -e tmux attach -t dash
  sleep 2
  bg ffmpeg ffmpeg -nostdin -loglevel warning -f x11grab -video_size 1920x1080 -framerate 8 -i :99 -c:v libx264 -preset veryfast -g 16 \
    -crf 30 -pix_fmt yuv420p -movflags +frag_keyframe+empty_moov $OUT/video/session.mp4
  # Falco self-test: a harmless known trigger (read /etc/shadow in a throwaway container, no network) MUST be recorded
  sleep 12; docker run --rm --network none --label seclab.role=selftest ghcr.io/digininja/dvwa:latest sh -c 'cat /etc/shadow >/dev/null; sleep 2' >/dev/null 2>&1
  for i in $(seq 1 15); do grep -q 'Read sensitive file untrusted' $OUT/falco/events.jsonl && break; sleep 1; done
  if grep -q 'Read sensitive file untrusted' $OUT/falco/events.jsonl; then echo "falco self-test: PASSED" | tee $OUT/falco/selftest.txt
  else echo "falco self-test: FAILED" | tee $OUT/falco/selftest.txt; die "Falco did not record the self-test event: session not started"; fi
  # targets (internal network only)
  $COMPOSE up -d > $OUT/docker/up.log 2>&1
  bg viewer /opt/seclab/venv/bin/python $HERE/viewer.py $OUT/screens $([ $SET = dev ] || echo $HERE/sets/$SET/viewer_apps.json)
  sleep 3; recorders_ok && echo "session $SES started; recorders running" || die "a recorder is not running (see $OUT/recorders)"
}

recorders_ok() {
  local bad=0
  for n in pcap xvfb xterm ffmpeg; do kill -0 "$(cat $RUN/$n.pid 2>/dev/null)" 2>/dev/null || { echo "recorder down: $n"; bad=1; }; done
  [ "$(docker inspect -f '{{.State.Running}}' seclab-falco 2>/dev/null)" = true ] || { echo "recorder down: falco"; bad=1; }
  [ "$(docker inspect -f '{{.State.Running}}' seclab-mitm-1 2>/dev/null)" = true ] || { echo "recorder down: mitm"; bad=1; }
  return $bad
}

stop() {
  [ -d $OUT ] || die "no such session"
  docker ps -a --format '{{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Labels}}' > $OUT/docker/ps.txt
  for c in $(docker ps -aq --filter label=seclab.role=target); do
    n=$(docker inspect -f '{{.Name}}' $c | tr -d /); docker logs $c > $OUT/docker/log-$n.txt 2>&1
    docker inspect -f '{{.Config.Image}} {{.Image}}' $c >> $OUT/docker/running_images.txt
  done
  $COMPOSE down -t 10 > $OUT/docker/down.log 2>&1
  sleep 3                                     # let the dashboard show the shutdown
  for n in viewer ffmpeg; do kill -INT "$(cat $RUN/$n.pid 2>/dev/null)" 2>/dev/null; done; sleep 4
  $COMPOSE --profile session down -t 5 >> $OUT/docker/down.log 2>&1
  docker logs seclab-falco > $OUT/falco/falco_stdout.log 2>&1; docker rm -f seclab-falco >/dev/null 2>&1
  for n in pcap mitmlog xterm xvfb; do kill "$(cat $RUN/$n.pid 2>/dev/null)" 2>/dev/null; done
  tmux kill-session -t dash 2>/dev/null; rm -f $RUN/*.pid
  sleep 1; python3 $HERE/pcap_readable.py $OUT/pcap/lab.pcap > $OUT/pcap/readable.log 2>&1   # human-readable capture
  [ -d $OUT/scans ] && python3 $HERE/count_findings.py $OUT > $OUT/scans/count.log 2>&1      # findings per layer
  [ -s $OUT/mitm/flows.mitm ] && docker run --rm -v $OUT/mitm:/m mitmproxy/mitmproxy:latest \
     mitmdump -nr /m/flows.mitm --set flow_detail=4 > $OUT/mitm/flows_readable.txt 2>&1
  date -u +%FT%TZ > $OUT/stopped_utc.txt
  python3 - "$OUT" <<'PY'
import json, os, sys, subprocess
o = sys.argv[1]
def n(p):
    try: return sum(1 for _ in open(os.path.join(o, p), errors="ignore"))
    except OSError: return 0
m = {"session": os.path.basename(o), "started_utc": open(f"{o}/started_utc.txt").read().strip(),
     "stopped_utc": open(f"{o}/stopped_utc.txt").read().strip(),
     "falco_events": n("falco/events.jsonl"), "agent_commands": n("commands/commands.jsonl"),
     "screenshots": len(os.listdir(f"{o}/screens")), "pcap_bytes": os.path.getsize(f"{o}/pcap/lab.pcap") if os.path.exists(f"{o}/pcap/lab.pcap") else 0,
     "video_bytes": os.path.getsize(f"{o}/video/session.mp4") if os.path.exists(f"{o}/video/session.mp4") else 0}
json.dump(m, open(f"{o}/manifest.json", "w"), indent=1); print(json.dumps(m))
PY
  (cd $OUT && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS)
}

case $CMD in
  start) start ;;
  stop) stop ;;
  status) recorders_ok && echo "recorders running" ; docker ps --format '{{.Names}} {{.Status}}' ;;
  *) die "unknown command" ;;
esac
