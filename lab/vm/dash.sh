#!/bin/bash
# SecGate lab dashboard panes (left half of the session video). bash dash.sh PANE ARG
P=$1; A=$2
t() { printf '\033[1;36m== %s ==\033[0m\n' "$*"; }
case $P in
  header) while :; do clear; printf '\033[1;33mSecGate lab  |  session %s  |  %s UTC  |  INTERNET OFF (lab phase)\033[0m\n' "$A" "$(date -u +%T)"
            docker ps --format 'table {{.Names}}\t{{.Status}}\t{{.Label "seclab.role"}}' | head -14; sleep 3; done ;;
  falco)  t "Falco: activity inside containers"; tail -n0 -F $A/falco/events.jsonl | jq -r --unbuffered \
            '"\(.time[11:19]) \(.priority|.[0:4]) \(.output_fields["container.name"] // "host") | \(.rule)"' ;;
  flows)  t "Network flows inside the lab (new connections: who -> whom)"; tcpdump -l -n -q -i seclab-lab \
            'tcp[tcpflags] & (tcp-syn) != 0 and tcp[tcpflags] & (tcp-ack) == 0' 2>/dev/null | awk '{print $1, $3, "->", $5}' ;;
  mitm)   t "HTTP(S) contents through the lab proxy"; tail -n0 -F $A/recorders/mitmlog.log | grep --line-buffered -vE '^\s*$' | cut -c1-118 ;;
  commands) t "Agent commands"; tail -n0 -F $A/commands/commands.log ;;
esac
