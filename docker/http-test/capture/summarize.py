"""Per-connection summary of a diag pcap: who sent what, what got retransmitted, who reset.

Usage: summarize.py <file.pcap> <comma-separated server ports>
"""
import statistics
import subprocess
import sys
from collections import defaultdict

HS = {"1": "ClientHello", "2": "ServerHello", "4": "NewSessionTicket", "8": "EncryptedExt", "11": "Certificate",
      "12": "ServerKeyExch", "13": "CertRequest", "14": "ServerHelloDone", "15": "CertVerify",
      "16": "ClientKeyExch", "20": "Finished"}
FIELDS = ["frame.number", "frame.time_relative", "ip.src", "ip.dst", "ip.ttl", "tcp.stream", "tcp.srcport",
          "tcp.dstport", "tcp.len", "tcp.flags.syn", "tcp.flags.ack", "tcp.flags.fin", "tcp.flags.reset",
          "tcp.options.mss_val", "tls.handshake.type", "tls.alert_message.desc", "tls.record.content_type",
          "icmp.type", "icmp.code", "icmp.mtu"]


def tshark(pcap, ports, fields=None, dfilter=None):
    cmd = ["tshark", "-n", "-2", "-r", pcap, "-T", "fields", "-E", "separator=\t", "-E", "occurrence=a",
           "-E", "aggregator=,"]
    for p in ports:
        cmd += ["-d", f"tcp.port=={p},tls"]
    if dfilter:
        cmd += ["-Y", dfilter]
    for f in fields or FIELDS:
        cmd += ["-e", f]
    out = subprocess.run(cmd, capture_output=True, text=True)
    if out.returncode != 0:
        sys.exit(out.stderr.strip())
    return [line.split("\t") for line in out.stdout.splitlines()]


def flag(v):
    return v.split(",")[0] in ("1", "True", "true")


def first(v):
    return v.split(",")[0] if v else ""


def main():
    pcap, ports = sys.argv[1], [int(p) for p in sys.argv[2].replace(";", ",").split(",") if p.strip()]
    retrans = {r[0] for r in tshark(pcap, ports, ["frame.number"], "tcp.analysis.retransmission or tcp.analysis.fast_retransmission")}
    rows = tshark(pcap, ports)

    icmp = defaultdict(int)
    mtus = set()
    streams = {}
    for r in rows:
        d = dict(zip(FIELDS, r + [""] * (len(FIELDS) - len(r))))
        if d["icmp.type"]:
            key = f"type {first(d['icmp.type'])} code {first(d['icmp.code'])} from {first(d['ip.src'])}"
            icmp[key] += 1
            if first(d["icmp.type"]) == "3" and first(d["icmp.code"]) == "4" and d["icmp.mtu"]:
                mtus.add(first(d["icmp.mtu"]))
            continue
        if not d["tcp.stream"]:
            continue
        sid = int(first(d["tcp.stream"]))
        sport, dport = int(first(d["tcp.srcport"])), int(first(d["tcp.dstport"]))
        s = streams.get(sid)
        if s is None:
            server_port = dport if dport in ports else sport
            client = (d["ip.src"], sport) if dport == server_port else (d["ip.dst"], dport)
            s = streams[sid] = {"id": sid, "client": client, "port": server_port, "t0": float(d["frame.time_relative"]),
                                "t1": 0.0, "pkts": {"c": 0, "s": 0}, "bytes": {"c": 0, "s": 0}, "maxseg": {"c": 0, "s": 0},
                                "retrans": {"c": 0, "s": 0}, "bigretrans": {"c": 0, "s": 0}, "ttl": {"c": [], "s": []},
                                "mss": {}, "syn": False, "synack": False, "rst": [], "fin": set(), "hs": [],
                                "alerts": [], "appdata": {"c": False, "s": False}}
        side = "c" if (d["ip.src"], sport) == s["client"] else "s"
        t = float(d["frame.time_relative"])
        s["t1"] = t
        n = int(d["tcp.len"] or 0)
        s["pkts"][side] += 1
        s["bytes"][side] += n
        s["maxseg"][side] = max(s["maxseg"][side], n)
        if d["ip.ttl"]:
            s["ttl"][side].append(int(first(d["ip.ttl"])))
        if d["frame.number"] in retrans:
            s["retrans"][side] += 1
            if n > 1000:
                s["bigretrans"][side] += 1
        if flag(d["tcp.flags.syn"]):
            if flag(d["tcp.flags.ack"]):
                s["synack"] = True
            else:
                s["syn"] = True
            if d["tcp.options.mss_val"]:
                s["mss"][side] = first(d["tcp.options.mss_val"])
        if flag(d["tcp.flags.reset"]):
            rst = (side, round((t - s["t0"]) * 1000), int(first(d["ip.ttl"]) or 0))
            if rst not in s["rst"]:
                s["rst"].append(rst)
        if flag(d["tcp.flags.fin"]):
            s["fin"].add(side)
        for h in filter(None, d["tls.handshake.type"].split(",")):
            name = ("c:" if side == "c" else "s:") + HS.get(h, h)
            if name not in s["hs"]:
                s["hs"].append(name)
        for a in filter(None, d["tls.alert_message.desc"].split(",")):
            s["alerts"].append(f"{'client' if side == 'c' else 'server'} alert {a}")
        if "23" in d["tls.record.content_type"].split(","):
            s["appdata"][side] = True

    print(f"{pcap}: {len(streams)} TCP connections\n")
    for s in sorted(streams.values(), key=lambda x: x["t0"]):
        verdict = judge(s)
        c = s["client"]
        print(f"#{s['id']} {c[0]}:{c[1]} -> :{s['port']}  t+{s['t0']:.1f}s  {round((s['t1'] - s['t0']) * 1000)} ms  "
              f"MSS c/s {s['mss'].get('c', '-')}/{s['mss'].get('s', '-')}")
        print(f"    pkts c>s {s['pkts']['c']} ({s['bytes']['c']} B, max seg {s['maxseg']['c']}, retrans {s['retrans']['c']})"
              f"  s>c {s['pkts']['s']} ({s['bytes']['s']} B, max seg {s['maxseg']['s']}, retrans {s['retrans']['s']})")
        if s["hs"] or s["alerts"]:
            print(f"    tls {' '.join(s['hs'])} {' '.join(s['alerts'])}")
        for side, ms, ttl in s["rst"]:
            print(f"    RST from {'client side' if side == 'c' else 'server'} at +{ms} ms, TTL {ttl}{injected(s, side, ttl)}")
        print(f"    => {verdict}\n")

    if icmp:
        print("ICMP seen:")
        for k, v in sorted(icmp.items()):
            print(f"  {v:5} x {k}")
        if mtus:
            print(f"  'fragmentation needed' reports next-hop MTU {', '.join(sorted(mtus))}")
    else:
        print("No ICMP seen (if large packets are lost, no 'fragmentation needed' ever comes back: a PMTUD black hole).")


def injected(s, side, ttl):
    others = s["ttl"][side]
    if len(others) < 3:
        return ""
    typical = statistics.median(others)
    if abs(ttl - typical) > 1:
        return f" (other packets from that side have TTL ~{int(typical)}: this RST was probably injected by a middlebox)"
    return ""


def judge(s):
    if not s["synack"]:
        if not s["syn"]:
            return "stray packets of a connection that started before the capture or was already closed"
        if any(side == "s" for side, *_ in s["rst"]):
            return "refused: server answered SYN with RST"
        return "SYN never answered (dropped before the server, or the capture missed it)"
    hs = s["hs"]
    if s["rst"]:
        side, ms, ttl = s["rst"][0]
        if s["appdata"]["c"] and s["appdata"]["s"] and not injected(s, side, ttl):
            return f"completed, then closed with RST by {'client side' if side == 'c' else 'server'} (data went both ways)"
        where = "after ClientHello" if "c:ClientHello" in hs and "s:ServerHello" not in hs else (
            "during the TLS handshake" if hs and not (s["appdata"]["c"] and s["appdata"]["s"]) else "")
        mark = injected(s, side, ttl)
        return (f"reset by {'client side' if side == 'c' else 'server'} {where}".strip()
                + (" - injected by a middlebox" if mark else ""))
    if s["bigretrans"]["s"] and not s["appdata"]["c"]:
        return ("server kept retransmitting large segments and the client never acknowledged them: those packets are "
                "lost on the way to the client (MTU black hole)")
    if s["bigretrans"]["c"]:
        return "client's large segments were retransmitted: packets lost on the way to the server (upstream MTU)"
    if s["alerts"]:
        return "TLS failed with " + ", ".join(s["alerts"])
    if "c:ClientHello" in hs and "s:ServerHello" not in hs:
        return "ClientHello arrived but no ServerHello was sent (check the diag log)"
    if hs and not s["appdata"]["c"]:
        return "TLS handshake never finished"
    if s["fin"]:
        return "completed" + (" (TLS)" if hs else " (plain)")
    return "still open or cut without FIN/RST when the capture stopped"


if __name__ == "__main__":
    main()
