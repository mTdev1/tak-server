#!/bin/bash
# VPN/TLS diagnostics on the TAK host. See FAQ "Clients on the VPN can't connect (TLS fails)".
#
#   ./scripts/capture.sh start [--stop-tak]   start the diag listener + packet capture
#   ./scripts/capture.sh stop                 stop both (TAK is not restarted automatically)
#   ./scripts/capture.sh summary [file.pcap]  per-connection summary of the newest (or given) pcap
#   ./scripts/capture.sh log                  follow the diag server's connection log
#
# Output lands in ./diag/ (pcaps and diag-log.jsonl).
set -euo pipefail
cd "$(dirname "$0")/.."

DOCKER_COMPOSE="docker compose"
command -v docker-compose >/dev/null && DOCKER_COMPOSE="docker-compose"
COMPOSE_FILE=docker-compose.yml
case "$(uname -m)" in aarch64 | arm64) COMPOSE_FILE=docker-compose.arm.yml ;; esac
DC="$DOCKER_COMPOSE -f $COMPOSE_FILE --profile diag"

case "${1:-}" in
start)
	if [ -n "$($DOCKER_COMPOSE -f $COMPOSE_FILE ps -q tak 2>/dev/null)" ]; then
		if [ "${2:-}" = "--stop-tak" ]; then
			$DOCKER_COMPOSE -f $COMPOSE_FILE stop tak
		else
			echo "TAK is running and uses the same ports. Stop it with: $0 start --stop-tak" >&2
			exit 1
		fi
	fi
	[ -f tak/CoreConfig.xml ] || echo "warning: tak/CoreConfig.xml not found; the tak/mtls profiles will use the self-signed cert" >&2
	mkdir -p diag
	$DC up -d --build diag diag-capture
	sleep 2
	$DC logs diag diag-capture | tail -n 20
	echo
	echo "Now run docker/http-test/probe.py from a client on the VPN, e.g.:"
	echo "  python3 probe.py --host <this host's IP> --ca root-ca.pem --p12 EUD1.p12 --p12-pass '<pass>' --report vpn.md"
	;;
stop)
	$DC rm -sf diag diag-capture
	echo "Stopped. Start TAK again with: $DOCKER_COMPOSE -f $COMPOSE_FILE start tak"
	;;
summary)
	$DC run --rm diag-capture summary "${2:-}"
	;;
log)
	tail -n 50 -f diag/diag-log.jsonl
	;;
*)
	sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'
	exit 1
	;;
esac
