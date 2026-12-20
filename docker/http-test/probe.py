#!/usr/bin/env python3
"""Probe a TAK host (or the diag listener, MODE=diag) through the VPN and show what gets through.

Run from a laptop with FortiClient connected, then again with it disconnected (or from the
LAN), and compare:

    python3 probe.py --host 10.0.0.5 --ca root-ca.pem --p12 EUD1.p12 --p12-pass 'secret' \
        --json vpn.json --report vpn-report.md

Python 3.8+ standard library only. `openssl` on PATH is needed only for --p12, and `ping` for
the MTU probe.

Steps per port (cell codes in the matrix: ok, TIMEOUT, RST, REFUSED, ALERT, VERIFY, EOF, ERR, -):
  tcp         TCP connect
  raw         send non-HTTP bytes, expect an echo            (diag listener only)
  http        plain HTTP GET                                  (diag listener only)
  self13      TLS 1.3, self-signed cert   (SNI self.diag)     (diag listener only)
  self12      TLS 1.2, self-signed cert   (SNI self.diag)     (diag listener only)
  tak         TLS, no SNI: the port's real cert (TAK CA chain, TLS 1.2), no client cert
  verify      as tak, verified against --ca
  mtls        as verify, presenting the client cert from --p12 / --cert
Then a payload sweep (download and upload, plain and TLS) on one port, a path MTU probe with
ping, and a TLS check of a public control host to spot FortiGate deep inspection.
"""
import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time

DEFAULT_PORTS = "8089,8443,8444,8446,9001,8080,9000"
STEPS = ["tcp", "raw", "http", "self13", "self12", "tak", "verify", "mtls"]
DEFAULT_SIZES = "512,1400,1500,4096,16384,65536,262144"
CODES = {"ok": "ok", "timeout": "TIMEOUT", "reset": "RST", "refused": "REFUSED", "alert": "ALERT",
         "verify": "VERIFY", "eof": "EOF", "unreachable": "UNREACH", "error": "ERR", "skip": "-", "bad": "BAD"}


# --------------------------------------------------------------------------- helpers

class StepError(Exception):
    def __init__(self, phase, exc, received=0):
        super().__init__(str(exc))
        self.phase, self.exc, self.received = phase, exc, received


def classify(exc):
    """Map an exception to (status, detail)."""
    if isinstance(exc, ssl.SSLCertVerificationError):
        return "verify", exc.verify_message or str(exc)
    if isinstance(exc, (ssl.SSLZeroReturnError, ssl.SSLEOFError)):
        return "eof", str(exc)
    if isinstance(exc, ssl.SSLError):
        reason = exc.reason or ""
        if "ALERT" in reason.upper():
            return "alert", reason.lower()
        if "UNEXPECTED_EOF" in reason.upper() or "EOF" in str(exc):
            return "eof", reason or str(exc)
        return "error", reason or str(exc)
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return "timeout", "no answer"
    if isinstance(exc, ConnectionRefusedError):
        return "refused", "connection refused (RST to SYN)"
    if isinstance(exc, ConnectionResetError):
        return "reset", "connection reset"
    if isinstance(exc, (BrokenPipeError, ConnectionAbortedError)):
        return "eof", str(exc)
    if isinstance(exc, OSError) and exc.errno in (51, 65, 101, 113, 10051, 10065):
        return "unreachable", str(exc)
    return "error", f"{type(exc).__name__}: {exc}"


def decode_cert(der):
    """Subject/issuer/fingerprint of a DER certificate using only the stdlib."""
    info = {"sha256": hashlib.sha256(der).hexdigest(), "bytes": len(der)}
    fd, path = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(ssl.DER_cert_to_PEM_cert(der))
        d = ssl._ssl._test_decode_cert(path)  # private but stable since Python 3.2
        info["subject"] = dn(d.get("subject"))
        info["issuer"] = dn(d.get("issuer"))
        info["not_after"] = d.get("notAfter")
    except Exception as e:  # noqa: BLE001 - decoding is best effort
        info["decode_error"] = str(e)
    finally:
        os.unlink(path)
    return info


def dn(rdns):
    return ", ".join(f"{k}={v}" for rdn in (rdns or ()) for k, v in rdn)


def pem_subjects(path):
    subjects = []
    text = open(path).read()
    for block in re.findall(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", text, re.S):
        subjects.append(decode_cert(ssl.PEM_cert_to_DER_cert(block)).get("subject"))
    return subjects


# --------------------------------------------------------------------------- probe

class Probe:
    def __init__(self, args):
        self.a = args
        self.results = []
        self.leaf = {}
        self.client_files = None

    def ctx(self, verify=False, client=False, max12=False, min13=False):
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        c.check_hostname = False
        if verify:
            c.load_verify_locations(self.a.ca)
            c.verify_mode = ssl.CERT_REQUIRED
        else:
            c.verify_mode = ssl.CERT_NONE
        if client:
            certfile, keyfile, password = self.client_files
            c.load_cert_chain(certfile, keyfile, password=password)
        if max12:
            c.maximum_version = ssl.TLSVersion.TLSv1_2
        if min13:
            c.minimum_version = ssl.TLSVersion.TLSv1_3
        return c

    def connect(self, port):
        try:
            return socket.create_connection((self.a.host, port), timeout=self.a.timeout)
        except Exception as e:
            raise StepError("connect", e)

    def tls(self, port, ctx, sni=None):
        sock = self.connect(port)
        try:
            s = ctx.wrap_socket(sock, server_hostname=sni, do_handshake_on_connect=False)
            s.settimeout(self.a.timeout)
            s.do_handshake()
            return s
        except Exception as e:
            sock.close()
            raise StepError("handshake", e)

    def http(self, sock, method="GET", path="/", body=b""):
        """Send one request, read until close. Returns (status_code, body_bytes)."""
        req = (f"{method} {path} HTTP/1.1\r\nHost: {self.a.host}\r\nUser-Agent: tak-diag-probe\r\n"
               f"Connection: close\r\nContent-Length: {len(body)}\r\n\r\n").encode()
        try:
            sock.sendall(req + body)
        except Exception as e:
            raise StepError("request", e)
        data = b""
        try:
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                data += chunk
        except Exception as e:
            if not (isinstance(e, (ssl.SSLZeroReturnError, ssl.SSLEOFError)) and b"\r\n\r\n" in data):
                raise StepError("response", e, received=len(data))
        finally:
            sock.close()
        head, _, rest = data.partition(b"\r\n\r\n")
        m = re.match(rb"HTTP/1\.[01] (\d{3})", head)
        if not m:
            raise StepError("response", ValueError(f"not an HTTP response ({len(data)} bytes)"), received=len(data))
        return int(m.group(1)), rest

    def record(self, port, step, fn):
        t0 = time.monotonic()
        res = {"port": port, "step": step}
        try:
            extra = fn() or {}
            res.update(status="ok", **extra)
        except StepError as e:
            status, detail = classify(e.exc)
            res.update(status=status, phase=e.phase, detail=detail, received=e.received)
        except Exception as e:  # noqa: BLE001
            status, detail = classify(e)
            res.update(status=status, detail=detail)
        res["ms"] = round((time.monotonic() - t0) * 1000)
        self.results.append(res)
        return res

    def skip(self, port, step, why):
        self.results.append({"port": port, "step": step, "status": "skip", "detail": why, "ms": 0})

    # ---- steps

    def s_tcp(self, port):
        self.connect(port).close()

    def s_raw(self, port):
        sock = self.connect(port)
        msg = b"tak-diag raw tcp probe 0123456789\n"
        got = b""
        try:
            sock.sendall(msg)
            while len(got) < len(msg):
                chunk = sock.recv(4096)
                if not chunk:
                    break
                got += chunk
        except Exception as e:
            raise StepError("response", e, received=len(got))
        finally:
            sock.close()
        if got != msg:
            raise StepError("response", ValueError(f"echo mismatch, got {got[:40]!r}"), received=len(got))

    def s_http(self, port):
        code, body = self.http(self.connect(port), path="/info")
        out = {"http_status": code}
        try:
            out["server_saw_client"] = json.loads(body).get("client")
        except ValueError:
            pass
        return out

    def _tls_info(self, port, step, s):
        der = s.getpeercert(binary_form=True)
        leaf = decode_cert(der) if der else {}
        out = {"tls_version": s.version(), "cipher": s.cipher()[0], "leaf": leaf}
        chain = getattr(s, "get_unverified_chain", None)
        if chain:
            try:
                certs = chain()
                certs = [c if isinstance(c, bytes) else c.public_bytes(ssl._ssl.ENCODING_DER) for c in certs]
                out["chain_len"] = len(certs)
                out["chain_bytes"] = sum(len(c) for c in certs)
            except Exception:  # noqa: BLE001
                pass
        self.leaf[(port, step)] = leaf
        return out

    def s_tls(self, port, step, ctx, sni, path="/info"):
        s = self.tls(port, ctx, sni)
        out = self._tls_info(port, step, s)
        code, body = self.http(s, path=path)
        out["http_status"] = code
        try:
            info = json.loads(body)
            out["server_profile"] = info.get("profile")
            out["server_saw_client_cert"] = info.get("client_cert")
        except ValueError:
            pass  # real TAK answers with its own pages
        return out

    def s_tls_noapp(self, port, step, ctx, sni=None):
        """TLS step that also works against a real TAK server: handshake, then one HTTP request
        whose failure (non-HTTP port such as 8089) does not count against the handshake."""
        s = self.tls(port, ctx, sni)
        out = self._tls_info(port, step, s)
        try:
            code, body = self.http(s, path="/info")
            out["http_status"] = code
            try:
                info = json.loads(body)
                out["server_profile"] = info.get("profile")
                out["server_saw_client_cert"] = info.get("client_cert")
            except ValueError:
                pass
        except StepError as e:
            status, detail = classify(e.exc)
            # A server that rejects the client cert in TLS 1.3 only says so after the handshake.
            if status in ("alert", "reset") or "certificate" in detail:
                raise
            out["after_handshake"] = f"{status}: {detail}"
        return out

    def run_port(self, port):
        r = self.record(port, "tcp", lambda: self.s_tcp(port))
        if r["status"] != "ok":
            for step in STEPS[1:]:
                self.skip(port, step, "tcp failed")
            return
        if self.a.real_tak:
            for step in ("raw", "http", "self13", "self12"):
                self.skip(port, step, "--real-tak")
        else:
            self.record(port, "raw", lambda: self.s_raw(port))
            self.record(port, "http", lambda: self.s_http(port))
            self.record(port, "self13", lambda: self.s_tls(port, "self13", self.ctx(min13=True), "self.diag"))
            self.record(port, "self12", lambda: self.s_tls(port, "self12", self.ctx(max12=True), "self.diag"))
        self.record(port, "tak", lambda: self.s_tls_noapp(port, "tak", self.ctx()))
        if self.a.ca:
            self.record(port, "verify", lambda: self.s_tls_noapp(port, "verify", self.ctx(verify=True)))
        else:
            self.skip(port, "verify", "no --ca")
        if self.client_files:
            self.record(port, "mtls", lambda: self.s_tls_noapp(port, "mtls", self.ctx(verify=bool(self.a.ca), client=True)))
        else:
            self.skip(port, "mtls", "no client cert")

    # ---- payload sweep

    def sweep(self, port):
        sizes = [int(x) for x in self.a.sizes.split(",")]
        rows = []
        for mode in ("plain", "tls12", "tak"):
            for direction in ("down", "up"):
                for size in sizes:
                    def fn(size=size, mode=mode, direction=direction):
                        if mode == "plain":
                            sock = self.connect(port)
                        elif mode == "tls12":
                            sock = self.tls(port, self.ctx(max12=True), "self.diag")
                        else:
                            sock = self.tls(port, self.ctx())
                        if direction == "down":
                            code, body = self.http(sock, path=f"/size/{size}")
                            if len(body) != size:
                                raise StepError("response", ValueError(f"got {len(body)} of {size} bytes"), received=len(body))
                        else:
                            code, body = self.http(sock, method="POST", path="/size", body=b"u" * size)
                            got = json.loads(body).get("body_bytes")
                            if got != size:
                                raise StepError("response", ValueError(f"server got {got} of {size} bytes"))
                        return {"http_status": code}
                    r = self.record(port, f"sweep-{mode}-{direction}-{size}", fn)
                    r.update(sweep=True, mode=mode, direction=direction, size=size)
                    self.results.remove(r)
                    rows.append(r)
                    if r["status"] != "ok":
                        break  # larger sizes will fail the same way
        return rows

    # ---- MTU / control host

    def path_mtu(self):
        system = platform.system()
        if not shutil.which("ping"):
            return {"status": "skip", "detail": "no ping"}

        def ping(size):
            if system == "Darwin":
                cmd = ["ping", "-c", "1", "-D", "-W", "2000", "-s", str(size), self.a.host]
            elif system == "Windows":
                cmd = ["ping", "-n", "1", "-f", "-w", "2000", "-l", str(size), self.a.host]
            else:
                cmd = ["ping", "-c", "1", "-M", "do", "-W", "2", "-s", str(size), self.a.host]
            try:
                return subprocess.run(cmd, capture_output=True, timeout=5).returncode == 0
            except subprocess.TimeoutExpired:
                return False

        if not ping(56):
            return {"status": "skip", "detail": "ICMP echo blocked or host not answering ping"}
        lo, hi = 56, 1472
        if ping(hi):
            return {"status": "ok", "path_mtu": hi + 28, "detail": "full 1500 bytes pass with DF set"}
        while hi - lo > 1:
            mid = (lo + hi) // 2
            if ping(mid):
                lo = mid
            else:
                hi = mid
        return {"status": "ok", "path_mtu": lo + 28, "detail": f"largest unfragmented IPv4 packet {lo + 28} bytes"}

    def control(self):
        host = self.a.control_host
        if not host or host == "none":
            return {"status": "skip"}
        try:
            sock = socket.create_connection((host, 443), timeout=self.a.timeout)
            s = self.ctx().wrap_socket(sock, server_hostname=host)
            leaf = decode_cert(s.getpeercert(binary_form=True))
            s.close()
            return {"status": "ok", "host": host, "issuer": leaf.get("issuer"), "subject": leaf.get("subject")}
        except Exception as e:  # noqa: BLE001
            status, detail = classify(e)
            return {"status": status, "host": host, "detail": detail}


# --------------------------------------------------------------------------- client cert

def prepare_client(args, tmp):
    if args.p12:
        if not shutil.which("openssl"):
            sys.exit("--p12 needs the openssl command; or pass --cert/--key/--chain PEM files")
        pw = f"pass:{args.p12_pass or ''}"
        parts = {}
        for name, flags in (("key", ["-nocerts", "-nodes"]), ("cert", ["-clcerts", "-nokeys"]), ("chain", ["-cacerts", "-nokeys"])):
            out = os.path.join(tmp, name + ".pem")
            for legacy in ([], ["-legacy"]):
                r = subprocess.run(["openssl", "pkcs12", "-in", args.p12, "-passin", pw, "-out", out] + flags + legacy,
                                   capture_output=True, text=True)
                if r.returncode == 0:
                    break
            else:
                sys.exit(f"openssl pkcs12 failed on {args.p12}: {r.stderr.strip()}")
            parts[name] = out
        full = os.path.join(tmp, "client-full.pem")
        with open(full, "w") as f:
            f.write(open(parts["cert"]).read() + open(parts["chain"]).read())
        return full, parts["key"], None
    if args.cert:
        full = os.path.join(tmp, "client-full.pem")
        with open(full, "w") as f:
            f.write(open(args.cert).read())
            if args.chain:
                f.write("\n" + open(args.chain).read())
        return full, args.key or args.cert, args.key_pass
    return None


# --------------------------------------------------------------------------- analysis

def analyse(probe, ports, sweep_rows, mtu, control):
    """Return a list of (severity, text) findings."""
    f = []
    R = {(r["port"], r["step"]): r for r in probe.results}

    def st(port, step):
        return R.get((port, step), {}).get("status")

    open_ports = [p for p in ports if st(p, "tcp") == "ok"]
    closed = [p for p in ports if st(p, "tcp") not in ("ok", None)]
    if closed:
        f.append(("info", "TCP does not connect on " + ", ".join(f"{p} ({CODES[st(p, 'tcp')]})" for p in closed)
                  + ". Blocked by the VPN policy, the host firewall, or nothing is listening."))
    if not open_ports:
        f.append(("bad", "No port accepts TCP. Nothing else can be tested; check routing over the VPN first."))
        return f

    for p in open_ports:
        plain_tested = st(p, "http") not in ("skip", None) or st(p, "raw") not in ("skip", None)
        plain_ok = st(p, "http") == "ok" or st(p, "raw") == "ok"
        tls_steps = [s for s in ("self13", "self12", "tak", "verify", "mtls") if st(p, s) not in ("skip", None)]
        # The tak and verify steps never send a client cert, so a server that insists on one (as TAK
        # does) answers certificate_required. That is expected, not a failure.
        expected = [s for s in ("tak", "verify") if "certificate_required" in R.get((p, s), {}).get("detail", "")]
        if expected:
            f.append(("info", f"Port {p}: the server requires a client certificate (certificate_required), as TAK "
                      "does; the steps without one are refused after a successful handshake."
                      + ("" if probe.client_files else " Pass --p12 to test the client cert.")))
        tls_steps = [s for s in tls_steps if s not in expected]
        bad = [s for s in tls_steps if st(p, s) != "ok"]
        if not bad:
            continue
        desc = ", ".join(f"{s}={CODES[st(p, s)]}" + (f" ({R[(p, s)].get('phase')})" if R[(p, s)].get("phase") else "") for s in bad)
        plain = ("plain works" if plain_ok else "plain also fails") if plain_tested else "plain not tested"
        f.append(("bad", f"Port {p}: {plain}; TLS failures: {desc}."))
        timeouts = [s for s in bad if st(p, s) == "timeout"]
        resets = [s for s in bad if st(p, s) in ("reset", "eof")]
        if timeouts:
            f.append(("why", f"Port {p}: the TLS handshake stalls ({', '.join(timeouts)}). Either packets of the server's "
                      "certificate flight are dropped (MTU/fragmentation) or a middlebox holds the connection while it "
                      "inspects it. Check the payload sweep and the server pcap: retransmits of large server segments "
                      "with no ACK point to MTU."))
        if resets:
            fast = [s for s in resets if R[(p, s)]["ms"] < 1000]
            f.append(("why", f"Port {p}: the connection is cut during TLS ({', '.join(resets)})"
                      + (" within a second, which looks like an IPS/DPI reset rather than lost packets." if fast else ".")
                      + " Check the server log: if the diag server never logged a reset or handshake failure for it, "
                      "something between you and the server injected it."))
        if st(p, "self13") == "ok" and st(p, "self12") not in ("ok", "skip", None):
            f.append(("why", f"Port {p}: TLS 1.3 works but TLS 1.2 fails with the same certificate. In TLS 1.2 the "
                      "certificate is visible on the wire, so a FortiGate certificate-inspection or IPS policy is acting "
                      "on it. TAK uses TLS 1.2."))
        if st(p, "self12") == "ok" and st(p, "tak") not in ("ok", "skip", None):
            chain = R.get((p, "self12"), {}).get("chain_bytes")
            f.append(("why", f"Port {p}: a self-signed cert over TLS 1.2 works but the TAK chain does not. That points "
                      "at the TAK certificate itself (its CA, or its larger size"
                      + (f"; self-signed chain is {chain} bytes" if chain else "") + ")."))
        if st(p, "verify") == "verify":
            f.append(("why", f"Port {p}: the certificate did not verify against --ca: {R[(p, 'verify')].get('detail')}."))
        if st(p, "mtls") not in ("ok", "skip", None) and st(p, "verify") in ("ok", "skip"):
            d = R[(p, "mtls")].get("detail", "")
            if st(p, "mtls") == "timeout":
                f.append(("why", f"Port {p}: TLS works without a client cert but stalls with one. The client cert "
                          "flight (client to server) is being dropped; compare the upload sweep."))
            else:
                f.append(("why", f"Port {p}: the server rejects the client cert ({d}). If this also happens off the VPN "
                          "it is a chain problem (see FAQ 'alert 80 internal_error'), not the VPN."))

    # Certificate swapped in transit?
    if probe.a.ca:
        ca_subjects = set(pem_subjects(probe.a.ca))
        for (port, step), leaf in probe.leaf.items():
            if step in ("tak", "verify") and leaf.get("issuer") and leaf["issuer"] not in ca_subjects \
                    and st(port, "verify") == "verify":
                f.append(("bad", f"Port {port}: the certificate received was issued by '{leaf['issuer']}', not by the "
                          "TAK CA. Something on the path replaces certificates (SSL deep inspection); mTLS to TAK "
                          "cannot work through it."))
                break
    for (port, step), leaf in probe.leaf.items():
        if step.startswith("self") and leaf.get("issuer") and "http-test" not in leaf["issuer"]:
            f.append(("bad", f"Port {port}: the self-signed diag cert arrived re-signed by '{leaf['issuer']}': SSL deep "
                      "inspection on the path."))
            break
    if control.get("status") == "ok" and re.search(r"forti", control.get("issuer", ""), re.I):
        f.append(("bad", f"Control host {control['host']} is presented with a certificate from '{control['issuer']}': "
                  "the VPN does SSL deep inspection on your traffic."))

    # Sweep
    for mode in ("plain", "tls12", "tak"):
        for direction in ("down", "up"):
            rows = [r for r in sweep_rows if r["mode"] == mode and r["direction"] == direction]
            failed = [r for r in rows if r["status"] != "ok"]
            if failed:
                ok_sizes = [r["size"] for r in rows if r["status"] == "ok"]
                fr = failed[0]
                if fr.get("phase") in ("connect", "handshake"):
                    f.append(("bad", f"Sweep {mode} {direction}: fails at the {fr['phase']} step ({CODES[fr['status']]}) "
                              "before any payload is sent."))
                else:
                    f.append(("bad", f"Sweep {mode} {direction}: works up to {max(ok_sizes) if ok_sizes else 0} bytes, "
                              f"fails at {fr['size']} ({CODES[fr['status']]}, {fr.get('detail')})."))
    plain_fail = any(r["status"] != "ok" and r.get("phase") not in ("connect", "handshake")
                     for r in sweep_rows if r["mode"] == "plain")
    tls_fail = any(r["status"] != "ok" for r in sweep_rows if r["mode"] != "plain")
    if sweep_rows and plain_fail:
        f.append(("why", "Large plain HTTP transfers fail too, so this is a path MTU / fragmentation problem, not TLS. "
                  "Ask for TCP MSS clamping on the VPN tunnel, or lower the MTU on the TAK host's interface as a workaround."))
    elif sweep_rows and tls_fail:
        f.append(("why", "Large plain transfers pass but TLS ones fail: full-size packets get through, so the TLS "
                  "failures come from inspection of TLS, not from MTU."))

    if mtu.get("path_mtu") and mtu["path_mtu"] < 1500:
        f.append(("info", f"Path MTU to the host is {mtu['path_mtu']} bytes (below 1500, normal for a VPN tunnel). Packets "
                  "larger than that are lost if the VPN neither fragments them nor clamps TCP MSS."))
    if not [x for x in f if x[0] == "bad"]:
        f.append(("ok", "Everything tested passed on this run."))
    return f


ADMIN_ASKS = {
    "inspection": "Exempt the TAK server address and ports 8089, 8443, 8444, 8446 and 9001 from SSL deep inspection (use certificate inspection or no SSL inspection for it).",
    "ips": "Check IPS / application control logs for connections to the TAK server on the ports above and whitelist the signature that fires (TLS with an untrusted or self-signed CA is a common trigger).",
    "mtu": "Enable TCP MSS clamping on the SSL-VPN / IPsec tunnel (or lower the tunnel MTU) so full-size TLS records fit through.",
}


def write_report(path, probe, ports, sweep_rows, mtu, control, findings):
    text = " ".join(t for _, t in findings)
    asks = []
    if "inspection" in text or "re-signed" in text:
        asks.append(ADMIN_ASKS["inspection"])
    if "IPS" in text or "reset" in text or "inspection of TLS" in text or "certificate-inspection" in text:
        asks.append(ADMIN_ASKS["ips"])
    if "MTU" in text and ("stalls" in text or "fragmentation problem" in text or "dropped" in text):
        asks.append(ADMIN_ASKS["mtu"])
    lines = [f"# TAK connectivity report: {probe.a.host}", "",
             f"Run at {time.strftime('%Y-%m-%d %H:%M:%S %Z')} from {platform.system()} {platform.release()}, "
             f"Python {platform.python_version()}, {ssl.OPENSSL_VERSION}.", "",
             "## Results", "", "```", matrix(probe, ports), "```", ""]
    if sweep_rows:
        lines += ["## Payload sweep", "", "```", sweep_table(sweep_rows), "```", ""]
    lines += ["## Path", "", f"- Path MTU: {mtu.get('path_mtu', mtu.get('detail'))}",
              f"- Control host: {control.get('host', 'skipped')} issuer {control.get('issuer', control.get('detail', '-'))}", "",
              "## Findings", ""]
    lines += [f"- **{sev}**: {t}" for sev, t in findings]
    if asks:
        lines += ["", "## What to ask the VPN administrator", ""] + [f"- {a}" for a in asks]
    with open(path, "w") as fh:
        fh.write("\n".join(lines) + "\n")


# --------------------------------------------------------------------------- output

def matrix(probe, ports):
    R = {(r["port"], r["step"]): r for r in probe.results}
    width = 9
    out = ["port  " + "".join(s.ljust(width) for s in STEPS)]
    for p in ports:
        out.append(str(p).ljust(6) + "".join(CODES[R.get((p, s), {"status": "skip"})["status"]].ljust(width) for s in STEPS))
    return "\n".join(out)


def sweep_table(rows):
    out = []
    for mode in ("plain", "tls12", "tak"):
        for direction in ("down", "up"):
            sel = [r for r in rows if r["mode"] == mode and r["direction"] == direction]
            if sel:
                out.append(f"{mode:6} {direction:4} " + "  ".join(f"{r['size']}:{CODES[r['status']]}" for r in sel))
    return "\n".join(out)


def color(text):
    if not sys.stdout.isatty():
        return text
    text = re.sub(r"\bok\b", "\033[32mok\033[0m", text)
    return re.sub(r"\b(TIMEOUT|RST|REFUSED|ALERT|VERIFY|EOF|UNREACH|ERR)\b", "\033[31m\\1\033[0m", text)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", required=True, help="TAK host address as reached over the VPN")
    ap.add_argument("--ports", default=DEFAULT_PORTS)
    ap.add_argument("--ca", help="root-ca.pem from tak/certs/files (enables the verify step)")
    ap.add_argument("--p12", help="client .p12, e.g. EUD1.p12 (enables the mtls step)")
    ap.add_argument("--p12-pass", help="password of --p12")
    ap.add_argument("--cert", help="client cert PEM (alternative to --p12)")
    ap.add_argument("--key", help="client key PEM")
    ap.add_argument("--key-pass", help="password of --key")
    ap.add_argument("--chain", help="intermediate PEM to send with --cert, e.g. SPVintermediate.pem")
    ap.add_argument("--timeout", type=float, default=10, help="seconds per network operation (default 10)")
    ap.add_argument("--sizes", default=DEFAULT_SIZES, help="payload sweep sizes in bytes")
    ap.add_argument("--sweep-port", type=int, help="port for the payload sweep (default: first port that passed tcp)")
    ap.add_argument("--no-sweep", action="store_true")
    ap.add_argument("--no-mtu", action="store_true")
    ap.add_argument("--control-host", default="example.com",
                    help="public HTTPS host used to detect deep inspection; 'none' to skip")
    ap.add_argument("--real-tak", action="store_true",
                    help="target is the real TAK server, not the diag listener: skip diag-only steps")
    ap.add_argument("--json", help="write all results to this JSON file")
    ap.add_argument("--report", help="write a markdown report for the VPN administrator")
    args = ap.parse_args()
    ports = [int(p) for p in args.ports.split(",") if p.strip()]

    probe = Probe(args)
    with tempfile.TemporaryDirectory() as tmp:
        probe.client_files = prepare_client(args, tmp)
        for p in ports:
            print(f"probing {args.host}:{p} ...", file=sys.stderr)
            probe.run_port(p)
        sweep_rows = []
        if not args.no_sweep and not args.real_tak:  # the sweep needs the diag listener's /size route
            open_ports = [r["port"] for r in probe.results if r["step"] == "tcp" and r["status"] == "ok"]
            sp = args.sweep_port or (open_ports[0] if open_ports else None)
            if sp:
                print(f"payload sweep on {sp} ...", file=sys.stderr)
                sweep_rows = probe.sweep(sp)
    mtu = {"status": "skip"} if args.no_mtu else probe.path_mtu()
    control = probe.control()
    findings = analyse(probe, ports, sweep_rows, mtu, control)

    print()
    print(color(matrix(probe, ports)))
    if sweep_rows:
        print("\npayload sweep (size:result)")
        print(color(sweep_table(sweep_rows)))
    print(f"\npath MTU: {mtu.get('path_mtu', mtu.get('detail', '-'))}")
    if control.get("status") != "skip":
        print(f"control host {control.get('host')}: issuer {control.get('issuer', control.get('detail'))}")
    print("\nfailures:")
    for r in probe.results:
        if r["status"] not in ("ok", "skip"):
            print(f"  {r['port']:>5} {r['step']:<7} {CODES[r['status']]:<8} {r['ms']:>6} ms  "
                  f"phase={r.get('phase', '-')} {r.get('detail', '')}"
                  + (f" (received {r['received']} bytes)" if r.get("received") else ""))
    for (port, step), leaf in sorted(probe.leaf.items()):
        if step in ("self12", "tak"):
            print(f"  cert {port}/{step}: subject [{leaf.get('subject')}] issuer [{leaf.get('issuer')}]")
    print("\nfindings:")
    for sev, text in findings:
        print(f"  [{sev}] {text}")

    if args.json:
        with open(args.json, "w") as fh:
            json.dump({"host": args.host, "time": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "openssl": ssl.OPENSSL_VERSION,
                       "results": probe.results, "sweep": sweep_rows, "mtu": mtu, "control": control,
                       "findings": findings}, fh, indent=2)
        print(f"\nwrote {args.json}")
    if args.report:
        write_report(args.report, probe, ports, sweep_rows, mtu, control, findings)
        print(f"wrote {args.report}")


if __name__ == "__main__":
    main()
