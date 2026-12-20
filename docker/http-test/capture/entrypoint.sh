#!/bin/sh
# capture            tcpdump the diag/TAK ports plus ICMP into /captures/diag-<time>.pcap
# summary [file]     per-connection summary of a pcap (default: the newest one)
set -eu

PORTS="${DIAG_PORTS:-8080,8089,8443,8444,8446,9000,9001}"

case "${1:-capture}" in
capture)
	# Capture on the interface clients arrive on. With -i any, Docker's NAT makes every
	# packet appear twice, which looks like retransmits.
	IFACE="${CAPTURE_IFACE:-$(ip route show default | awk '/default/ {print $5; exit}')}"
	FILTER="icmp or icmp6 or ($(echo "$PORTS" | tr ',;' '  ' | awk '{for (i = 1; i <= NF; i++) printf "%stcp port %s", (i > 1 ? " or " : ""), $i}'))"
	FILE="/captures/diag-$(date +%Y%m%d-%H%M%S).pcap"
	echo "capturing on $IFACE into $FILE"
	echo "filter: $FILTER"
	exec tcpdump -i "$IFACE" -n -s 0 -U -w "$FILE" "$FILTER"
	;;
summary)
	shift
	FILE="${1:-$(ls -t /captures/*.pcap 2>/dev/null | head -n 1)}"
	[ -n "$FILE" ] || { echo "no pcap in /captures"; exit 1; }
	case "$FILE" in /*) ;; *) FILE="/captures/$FILE" ;; esac
	exec python3 /app/summarize.py "$FILE" "$PORTS"
	;;
*)
	exec "$@"
	;;
esac
