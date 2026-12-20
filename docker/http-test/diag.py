"""VPN/TLS diagnostic listener (MODE=diag).

Every port accepts the same things on every connection and logs what happened:
  - raw TCP (anything that is not HTTP is echoed back)
  - plain HTTP
  - TLS, with the certificate profile chosen by SNI or by the port's default:
      self  self-signed cert generated at image build (CN=http-test)
      tak   the real TAK server cert + root CA, capped at TLS 1.2 like CoreConfig.xml
      mtls  as tak, and also requests a client cert signed by the TAK root CA
            (default on every port except 8446, which defaults to tak)
    SNI "self.diag", "tak.diag" or "mtls.diag" picks a profile explicitly.

HTTP routes (plain or inside TLS):
  GET  /size/<bytes>   returns that many bytes of padding (download sweep)
  POST /size           returns how many body bytes arrived (upload sweep)
  anything else        JSON describing the connection as the server saw it

Each connection writes JSON lines (tcp_accept, client_hello, handshake_*, request, close)
to stdout and to $LOG_FILE.
"""
import itertools
import json
import os
import re
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import xml.etree.ElementTree as ET


def _ports(value):
    return [int(p) for p in value.replace(";", ",").split(",") if p.strip()]


PORTS = _ports(os.environ.get("DIAG_PORTS", "8080,8089,8443,8444,8446,9000,9001"))
# Port -> TLS profile when the client sends no recognised SNI. Mirrors TAK: 8089 (CoT),
# 8443 (web/API), 8444 (federation HTTPS) and 9001 (federation v2) ask for a client cert,
# 8446 (cert enrollment) does not. Other ports (8080, 9000) behave like 8089, so a
# difference between them and the TAK ports is about the port number, not the TLS.
DEFAULT_PROFILE = "mtls"
DEFAULT_PROFILES = {8446: "tak"}
for item in os.environ.get("DIAG_PROFILES", "").replace(";", ",").split(","):
    if "=" in item:
        p, prof = item.split("=", 1)
        DEFAULT_PROFILES[int(p)] = prof.strip()

TAK_DIR = os.environ.get("TAK_DIR", "/tak")
CERT_DIR = os.environ.get("CERT_DIR", os.path.join(TAK_DIR, "certs", "files"))
CORECONFIG = os.environ.get("CORECONFIG", os.path.join(TAK_DIR, "CoreConfig.xml"))
SELF_CERT = os.environ.get("CERT_FILE", "/app/cert.pem")
SELF_KEY = os.environ.get("KEY_FILE", "/app/key.pem")
# TAK pins TLS 1.2 (CoreConfig <tls context="TLSv1.2">). In 1.2 the certificate travels in
# clear text, so a middlebox can read and judge it; in 1.3 it is encrypted.
TAK_ALLOW_TLS13 = os.environ.get("DIAG_TAK_TLS13", "") == "1"
REQUIRE_CLIENT_CERT = os.environ.get("DIAG_REQUIRE_CLIENT_CERT", "") == "1"
HANDSHAKE_TIMEOUT = float(os.environ.get("DIAG_HANDSHAKE_TIMEOUT", "15"))
IDLE_TIMEOUT = float(os.environ.get("DIAG_IDLE_TIMEOUT", "30"))
LOG_FILE = os.environ.get("LOG_FILE", "/captures/diag-log.jsonl")
MAX_SIZE = 64 * 1024 * 1024

HTTP_RE = re.compile(rb"^(GET|POST|PUT|HEAD|OPTIONS|DELETE|PATCH|CONNECT) \S+ HTTP/1\.[01]")
PQ_GROUPS = {0x11EC: "X25519MLKEM768", 0x11EB: "SecP256r1MLKEM768", 0x11ED: "SecP384r1MLKEM1024", 0x6399: "X25519Kyber768Draft00"}
TLS_VERSIONS = {0x0301: "TLSv1.0", 0x0302: "TLSv1.1", 0x0303: "TLSv1.2", 0x0304: "TLSv1.3"}

_log_lock = threading.Lock()
_log_fh = None
_conn_ids = itertools.count(1)


def log(event, **fields):
    line = json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%S") + f".{int(time.time() * 1000) % 1000:03d}", "event": event, **fields})
    with _log_lock:
        print(line, flush=True)
        if _log_fh:
            _log_fh.write(line + "\n")
            _log_fh.flush()


# --------------------------------------------------------------------------- certificates

def _tak_server_identity():
    """Return (name, key_password) of the TAK server cert, read from CoreConfig.xml."""
    name = os.environ.get("TAK_SERVER_NAME")
    password = os.environ.get("TAK_KEY_PASS")
    try:
        root = ET.parse(CORECONFIG).getroot()
        for el in root.iter():
            if el.tag.split("}")[-1] == "tls" and el.get("keystoreFile"):
                name = name or os.path.splitext(os.path.basename(el.get("keystoreFile")))[0]
                password = password or el.get("keystorePass")
                break
    except (OSError, ET.ParseError):
        pass
    return name, password


def _cert_summary(path):
    try:
        out = subprocess.run(["openssl", "x509", "-in", path, "-noout", "-subject", "-issuer"],
                             capture_output=True, text=True, timeout=5).stdout
        return " | ".join(line.strip() for line in out.splitlines())
    except (OSError, subprocess.SubprocessError):
        return "?"


def build_contexts():
    """Return ({profile: SSLContext}, info dict)."""
    info = {}
    self_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    self_ctx.load_cert_chain(SELF_CERT, SELF_KEY)
    contexts = {"self": self_ctx}
    info["self"] = {"cert": _cert_summary(SELF_CERT), "chain_bytes": os.path.getsize(SELF_CERT)}

    name, password = _tak_server_identity()
    root_ca = os.path.join(CERT_DIR, "root-ca.pem")
    leaf = os.path.join(CERT_DIR, f"{name}.pem") if name else None
    key = os.path.join(CERT_DIR, f"{name}.key") if name else None
    problem = None
    if not name:
        problem = f"no TAK server name: {CORECONFIG} unreadable and TAK_SERVER_NAME unset"
    elif not all(os.path.isfile(p) for p in (root_ca, leaf, key)):
        problem = f"missing one of {root_ca}, {leaf}, {key}"

    if problem is None:
        # Send leaf + root, like the TAK keystore does, so the handshake has the real size.
        chain_file = tempfile.NamedTemporaryFile("wb", suffix=".pem", delete=False)
        with open(leaf, "rb") as a, open(root_ca, "rb") as b:
            chain_file.write(a.read().rstrip() + b"\n" + b.read())
        chain_file.close()
        try:
            for prof in ("tak", "mtls"):
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.load_cert_chain(chain_file.name, key, password=password)
                if not TAK_ALLOW_TLS13:
                    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
                if prof == "mtls":
                    ctx.load_verify_locations(root_ca)  # TAK trusts only the root (truststore-root.jks)
                    ctx.verify_mode = ssl.CERT_REQUIRED if REQUIRE_CLIENT_CERT else ssl.CERT_OPTIONAL
                contexts[prof] = ctx
            info["tak"] = {"cert": _cert_summary(leaf), "chain_bytes": os.path.getsize(chain_file.name),
                           "max_tls": "TLSv1.3" if TAK_ALLOW_TLS13 else "TLSv1.2"}
            info["mtls"] = {"client_ca": _cert_summary(root_ca),
                            "client_cert": "required" if REQUIRE_CLIENT_CERT else "optional"}
        except (ssl.SSLError, OSError) as e:
            problem = f"cannot load {leaf}/{key}: {e}"

    if problem:
        log("warning", message=f"TAK certs unavailable, 'tak' and 'mtls' fall back to self-signed: {problem}")
        contexts["tak"] = contexts["mtls"] = self_ctx
        info["tak"] = info["mtls"] = {"fallback": "self", "reason": problem}
    return contexts, info


# --------------------------------------------------------------------------- ClientHello

def parse_client_hello(record):
    """Pull SNI, ALPN, versions and key-share groups out of a TLS ClientHello record."""
    out = {"record_bytes": len(record)}
    try:
        body = record[5:]
        if body[0] != 1:
            out["error"] = f"handshake type {body[0]} is not ClientHello"
            return out
        hs_len = int.from_bytes(body[1:4], "big")
        out["hello_bytes"] = hs_len + 4
        if hs_len + 4 > len(body):
            out["fragmented_over_records"] = True
        p = 4 + 2 + 32
        p += 1 + body[p]  # session id
        p += 2 + struct.unpack(">H", body[p:p + 2])[0]  # cipher suites
        p += 1 + body[p]  # compression
        end = p + 2 + struct.unpack(">H", body[p:p + 2])[0]
        p += 2
        while p + 4 <= min(end, len(body)):
            etype, elen = struct.unpack(">HH", body[p:p + 4])
            ext = body[p + 4:p + 4 + elen]
            if etype == 0 and len(ext) > 5:
                out["sni"] = ext[5:5 + struct.unpack(">H", ext[3:5])[0]].decode(errors="replace")
            elif etype == 16 and len(ext) > 2:
                alpn, q = [], 2
                while q < len(ext):
                    n = ext[q]
                    alpn.append(ext[q + 1:q + 1 + n].decode(errors="replace"))
                    q += 1 + n
                out["alpn"] = alpn
            elif etype == 43 and ext:
                out["versions"] = [TLS_VERSIONS.get(struct.unpack(">H", ext[i:i + 2])[0], hex(struct.unpack(">H", ext[i:i + 2])[0]))
                                   for i in range(1, 1 + ext[0], 2)]
            elif etype == 51 and len(ext) > 2:
                groups, q = [], 2
                while q + 4 <= len(ext):
                    g, klen = struct.unpack(">HH", ext[q:q + 4])
                    groups.append(PQ_GROUPS.get(g, hex(g)))
                    q += 4 + klen
                out["key_shares"] = groups
                out["post_quantum"] = any(g in PQ_GROUPS.values() for g in groups)
            p += 4 + elen
    except (IndexError, struct.error) as e:
        out["error"] = f"parse: {e}"
    return out


def peek_client_hello(conn):
    """Wait for the whole first TLS record without consuming it. Returns (bytes, complete)."""
    deadline = time.monotonic() + HANDSHAKE_TIMEOUT
    data = b""
    while True:
        try:
            data = conn.recv(65536, socket.MSG_PEEK)
        except socket.timeout:
            return data, False
        if not data:
            return data, False
        if len(data) >= 5:
            need = 5 + struct.unpack(">H", data[3:5])[0]
            if len(data) >= need:
                return data[:need], True
        if time.monotonic() > deadline:
            return data, False
        time.sleep(0.02)


# --------------------------------------------------------------------------- connection

class Conn:
    def __init__(self, sock, addr, port):
        self.sock = sock
        self.port = port
        self.rec = {"conn": f"{port}-{next(_conn_ids)}", "port": port, "client": f"{addr[0]}:{addr[1]}"}
        self.t0 = time.monotonic()
        self.bytes_in = 0
        self.bytes_out = 0
        self.tls = None
        self.hello = None
        self.profile = None

    def ms(self):
        return round((time.monotonic() - self.t0) * 1000)

    def log(self, event, **fields):
        log(event, **self.rec, ms=self.ms(), **fields)

    def close(self, outcome, **fields):
        self.log("close", outcome=outcome, bytes_in=self.bytes_in, bytes_out=self.bytes_out,
                 transport="tls" if self.tls else "plain", profile=self.profile, **fields)
        if outcome == "ok":
            self._graceful_shutdown()
        try:
            self.sock.close()
        except OSError:
            pass

    def _graceful_shutdown(self):
        """Send close_notify + FIN and drain, so a clean exchange never ends in a server RST
        (which in a pcap would look like the failures we are hunting)."""
        try:
            self.sock.settimeout(2)
            if self.tls:
                self.sock = self.sock.unwrap()
            self.sock.shutdown(socket.SHUT_WR)
            while self.sock.recv(4096):
                pass
        except (OSError, ValueError):
            pass

    def recv(self, n=65536):
        data = self.sock.recv(n)
        self.bytes_in += len(data)
        return data

    def send(self, data):
        self.sock.sendall(data)
        self.bytes_out += len(data)


def handle(sock, addr, port, contexts):
    c = Conn(sock, addr, port)
    c.log("tcp_accept")
    sock.settimeout(HANDSHAKE_TIMEOUT)
    try:
        first = sock.recv(1, socket.MSG_PEEK)
    except socket.timeout:
        return c.close("client_silent", detail=f"no data within {HANDSHAKE_TIMEOUT}s after TCP connect")
    except ConnectionResetError:
        return c.close("reset_by_peer", phase="before_data")
    if not first:
        return c.close("client_closed", phase="before_data")

    if first == b"\x16":
        record, complete = peek_client_hello(sock)
        c.hello = parse_client_hello(record) if len(record) >= 9 else {"record_bytes": len(record)}
        c.log("client_hello", complete=complete, **c.hello)
        if not complete:
            # Client->server segments went missing: the ClientHello never fully arrived.
            return c.close("client_hello_incomplete", got_bytes=len(record))
        sni = (c.hello.get("sni") or "").lower()
        c.profile = sni.split(".")[0] if sni.endswith(".diag") and sni.split(".")[0] in contexts else DEFAULT_PROFILES.get(port, DEFAULT_PROFILE)
        tls = contexts[c.profile].wrap_socket(sock, server_side=True, do_handshake_on_connect=False)
        tls.settimeout(HANDSHAKE_TIMEOUT)
        try:
            tls.do_handshake()
        except socket.timeout:
            return c.close("handshake_timeout", detail="server flight sent, client never finished (lost packets or a middlebox holding the connection)")
        except ssl.SSLError as e:
            return c.close("handshake_failed", reason=e.reason, error=str(e))
        except ConnectionResetError:
            return c.close("reset_by_peer", phase="handshake")
        except OSError as e:
            return c.close("handshake_error", error=str(e))
        c.sock = c.tls = tls
        peer = tls.getpeercert() or {}
        c.client_cert = _name(peer.get("subject")) if peer else None
        c.log("handshake_ok", profile=c.profile, version=tls.version(), cipher=tls.cipher()[0],
              client_cert=c.client_cert, client_cert_issuer=_name(peer.get("issuer")) if peer else None)
    else:
        c.client_cert = None

    c.sock.settimeout(IDLE_TIMEOUT)
    try:
        serve_app(c)
    except socket.timeout:
        c.close("idle_timeout")
    except ConnectionResetError:
        c.close("reset_by_peer", phase="data")
    except ssl.SSLError as e:
        c.close("tls_error", phase="data", reason=e.reason, error=str(e))
    except (BrokenPipeError, OSError) as e:
        c.close("error", phase="data", error=str(e))


def _name(rdns):
    if not rdns:
        return None
    return ",".join(f"{k}={v}" for rdn in rdns for k, v in rdn)


def serve_app(c):
    data = c.recv()
    if not data:
        return c.close("client_closed", phase="before_request")
    if not HTTP_RE.match(data):
        # Raw TCP: echo everything back until the client closes.
        echoed = 0
        while data:
            c.send(data)
            echoed += len(data)
            data = c.recv()
        return c.close("ok", app="raw_echo", echoed=echoed)

    while b"\r\n\r\n" not in data and len(data) < 65536:
        more = c.recv()
        if not more:
            return c.close("client_closed", phase="headers")
        data += more
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    method, path = lines[0].split(" ")[:2]
    headers = dict(line.split(": ", 1) for line in lines[1:] if ": " in line)
    length = int(headers.get("Content-Length", headers.get("content-length", "0")) or 0)
    while len(body) < length:
        more = c.recv()
        if not more:
            return c.close("client_closed", phase="body", body_expected=length, body_got=len(body))
        body += more
    c.log("request", method=method, path=path, body_bytes=len(body), user_agent=headers.get("User-Agent"))

    m = re.match(r"^/size/(\d+)$", path)
    if method == "GET" and m:
        size = min(int(m.group(1)), MAX_SIZE)
        _respond(c, 200, "application/octet-stream", size=size)
        return c.close("ok", app="http", path=path, sent_payload=size)

    info = {
        "port": c.port,
        "client": c.rec["client"],
        "transport": "tls" if c.tls else "plain",
        "profile": c.profile,
        "tls_version": c.tls.version() if c.tls else None,
        "cipher": c.tls.cipher()[0] if c.tls else None,
        "client_cert": c.client_cert,
        "client_hello": c.hello,
        "method": method,
        "path": path,
        "body_bytes": len(body),
        "headers": headers,
    }
    _respond(c, 200, "application/json", payload=json.dumps(info, indent=2).encode())
    c.close("ok", app="http", path=path)


def _respond(c, status, ctype, payload=None, size=None):
    length = len(payload) if payload is not None else size
    c.send(f"HTTP/1.1 {status} OK\r\nContent-Type: {ctype}\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n".encode())
    if payload is not None:
        c.send(payload)
        return
    chunk = (b"0123456789abcdef" * 4096)
    left = size
    while left > 0:
        c.send(chunk[:min(left, len(chunk))])
        left -= len(chunk)


# --------------------------------------------------------------------------- main

def serve(port, contexts):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(128)
    while True:
        sock, addr = srv.accept()
        threading.Thread(target=handle, args=(sock, addr, port, contexts), daemon=True).start()


def main():
    global _log_fh
    if LOG_FILE:
        try:
            os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
            _log_fh = open(LOG_FILE, "a")
        except OSError as e:
            print(f"cannot open {LOG_FILE}: {e}", file=sys.stderr)
    contexts, info = build_contexts()
    log("listening", ports={p: DEFAULT_PROFILES.get(p, DEFAULT_PROFILE) for p in PORTS}, profiles=info,
        handshake_timeout=HANDSHAKE_TIMEOUT)
    threads = [threading.Thread(target=serve, args=(p, contexts), daemon=True) for p in PORTS]
    for t in threads:
        t.start()
    for t in threads:
        t.join()


if __name__ == "__main__":
    main()
