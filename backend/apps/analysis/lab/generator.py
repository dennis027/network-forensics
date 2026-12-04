"""Synthetic lab capture with known-bad activity, for demos, tests and detection tuning.

Every address is from RFC 1918 / RFC 5737 documentation space and every domain is under a
reserved name (``.example``, ``.test``), so nothing here points at a real system.

TLS sessions are produced by a real in-memory handshake (Python ``ssl`` over MemoryBIO,
TLS 1.2 so certificates are visible on the wire); the bytes are then cut into TCP
segments. Zeek therefore sees genuine ClientHello/ServerHello/Certificate messages.

Scenarios (ground truth, used by tests and the guided demo):

=================  ===============  ====================================================
scenario           host             what happens
=================  ===============  ====================================================
baseline           10.20.0.15/.31   DNS, HTTP and CA-signed TLS to ordinary sites
beacon             10.20.0.23       HTTP POST /gate.php every ~60 s (±2.5 %) to C2
self_signed_tls    10.20.0.23       TLS to the C2 with a self-signed, expired cert
long_connection    10.20.0.23       SSH session held open ~2.5 h with keepalives
dns_tunnel         10.20.0.31       250 TXT queries with high-entropy labels
dga                10.20.0.44       80 random domains, all NXDOMAIN
exfil              10.20.0.52       12 MiB HTTP POST to an external host on :8080
port_scan          10.20.0.66       SYN scan of 300 ports + :445 sweep of /26
brute_force        10.20.0.99       80 short SSH sessions to 10.20.0.10 in 3 min
exe_download       10.20.0.15       PowerShell UA fetches .exe from a bare IP
=================  ===============  ====================================================
"""

from __future__ import annotations

import base64
import datetime as dt
import random
import ssl
import string
import tempfile
from pathlib import Path

BASE_TS = dt.datetime(2026, 11, 20, 8, 0, 0, tzinfo=dt.UTC).timestamp()

RESOLVER = "10.20.0.2"
SERVER = "10.20.0.10"
WORKSTATION = "10.20.0.15"
COMPROMISED = "10.20.0.23"
TUNNELLER = "10.20.0.31"
DGA_HOST = "10.20.0.44"
EXFIL_HOST = "10.20.0.52"
SCANNER = "10.20.0.66"
BRUTE = "10.20.0.99"

C2_IP = "203.0.113.50"
C2_DOMAIN = "cdn-update-check.example.net"
EXFIL_DEST = "198.51.100.77"
PAYLOAD_IP = "198.51.100.23"
TUNNEL_DOMAIN = "t.exfil-tunnel.example"
LEGIT = {"www.example.com": "192.0.2.80", "updates.example.org": "192.0.2.81", "portal.example.org": "192.0.2.44"}

GROUND_TRUTH = {
    "beacon": {"src": COMPROMISED, "dst": C2_IP, "domain": C2_DOMAIN, "interval": 60},
    "self_signed_tls": {"src": COMPROMISED, "dst": C2_IP, "sni": C2_DOMAIN},
    "long_connection": {"src": COMPROMISED, "dst": "192.0.2.10", "port": 22},
    "dns_tunnel": {"src": TUNNELLER, "domain": TUNNEL_DOMAIN},
    "dga": {"src": DGA_HOST},
    "exfil": {"src": EXFIL_HOST, "dst": EXFIL_DEST},
    "port_scan": {"src": SCANNER, "dst": SERVER},
    "brute_force": {"src": BRUTE, "dst": SERVER, "port": 22},
    "exe_download": {"src": WORKSTATION, "dst": PAYLOAD_IP},
}


def _mac(ip: str) -> str:
    parts = [int(p) for p in ip.split(".")]
    return "02:00:" + ":".join(f"{p:02x}" for p in parts)


class Capture:
    def __init__(self, seed: int = 7):
        from scapy.all import IP, TCP, UDP, Ether  # noqa: PLC0415 - scapy only in the analysis image

        self.Ether, self.IP, self.TCP, self.UDP = Ether, IP, TCP, UDP
        self.rng = random.Random(seed)  # noqa: S311 - reproducible lab data, not cryptography
        self.packets = []

    # --- primitives ----------------------------------------------------------------------
    def _l3(self, src, dst):
        return self.Ether(src=_mac(src), dst=_mac(dst)) / self.IP(src=src, dst=dst, ttl=64)

    def add(self, pkt, ts):
        pkt.time = ts
        self.packets.append(pkt)

    def ephemeral(self) -> int:
        return self.rng.randint(49152, 65000)

    def tcp_session(self, c, s, sport, t0, exchanges, *, rtt=0.03, mss=1448, close=True, cport=None):
        """Full TCP conversation. ``exchanges`` = [(sender 'c'|'s', payload bytes, delay before)]."""
        T = self.TCP
        cport = cport or self.ephemeral()
        cseq, sseq = self.rng.randint(1, 2**31), self.rng.randint(1, 2**31)
        t = t0
        self.add(self._l3(c, s) / T(sport=cport, dport=sport, flags="S", seq=cseq), t)
        t += rtt / 2
        self.add(self._l3(s, c) / T(sport=sport, dport=cport, flags="SA", seq=sseq, ack=cseq + 1), t)
        t += rtt / 2
        cseq += 1
        sseq += 1
        self.add(self._l3(c, s) / T(sport=cport, dport=sport, flags="A", seq=cseq, ack=sseq), t)
        for who, data, delay in exchanges:
            t += delay
            src, dst, sp, dp = (c, s, cport, sport) if who == "c" else (s, c, sport, cport)
            seq, ack = (cseq, sseq) if who == "c" else (sseq, cseq)
            for i in range(0, len(data), mss):
                chunk = data[i:i + mss]
                self.add(self._l3(src, dst) / T(sport=sp, dport=dp, flags="PA", seq=seq, ack=ack) / chunk, t)
                seq += len(chunk)
                t += 0.0002
            if who == "c":
                cseq = seq
            else:
                sseq = seq
            t += rtt / 2
            self.add(self._l3(dst, src) / T(sport=dp, dport=sp, flags="A", seq=ack, ack=seq), t)
        if close:
            t += 0.01
            self.add(self._l3(c, s) / T(sport=cport, dport=sport, flags="FA", seq=cseq, ack=sseq), t)
            t += rtt / 2
            self.add(self._l3(s, c) / T(sport=sport, dport=cport, flags="FA", seq=sseq, ack=cseq + 1), t)
            t += rtt / 2
            self.add(self._l3(c, s) / T(sport=cport, dport=sport, flags="A", seq=cseq + 1, ack=sseq + 1), t)
        return t

    def dns(self, client, t, qname, qtype="A", answers=(), rcode=0, ttl=300):
        from scapy.all import DNS, DNSQR, DNSRR  # noqa: PLC0415

        qid = self.rng.randint(1, 65535)
        sport = self.ephemeral()
        q = DNS(id=qid, rd=1, qd=DNSQR(qname=qname, qtype=qtype))
        self.add(self._l3(client, RESOLVER) / self.UDP(sport=sport, dport=53) / q, t)
        an = None
        for value in answers:
            rr = DNSRR(rrname=qname, type=qtype, ttl=ttl, rdata=value if qtype != "TXT" else [value])
            an = rr if an is None else an / rr
        resp = DNS(id=qid, qr=1, rd=1, ra=1, rcode=rcode, qd=DNSQR(qname=qname, qtype=qtype), an=an)
        self.add(self._l3(RESOLVER, client) / self.UDP(sport=53, dport=sport) / resp, t + 0.004)
        return t + 0.005

    def syn_probe(self, src, dst, dport, t, outcome):
        """outcome: 'closed' (RST), 'open' (SYN-ACK then RST), 'filtered' (no reply)."""
        T = self.TCP
        sport = self.ephemeral()
        seq = self.rng.randint(1, 2**31)
        self.add(self._l3(src, dst) / T(sport=sport, dport=dport, flags="S", seq=seq), t)
        if outcome == "closed":
            self.add(self._l3(dst, src) / T(sport=dport, dport=sport, flags="RA", seq=0, ack=seq + 1), t + 0.0005)
        elif outcome == "open":
            self.add(self._l3(dst, src) / T(sport=dport, dport=sport, flags="SA", seq=7, ack=seq + 1), t + 0.0005)
            self.add(self._l3(src, dst) / T(sport=sport, dport=dport, flags="R", seq=seq + 1), t + 0.001)

    def write(self, path):
        from scapy.utils import wrpcap  # noqa: PLC0415

        self.packets.sort(key=lambda p: float(p.time))
        wrpcap(str(path), self.packets)


# --- TLS -----------------------------------------------------------------------------------

def _make_cert(cn: str, *, issuer_cn: str | None, not_before: dt.datetime, not_after: dt.datetime, sans=()):
    from cryptography import x509  # noqa: PLC0415
    from cryptography.hazmat.primitives import hashes, serialization  # noqa: PLC0415
    from cryptography.hazmat.primitives.asymmetric import ec  # noqa: PLC0415
    from cryptography.x509.oid import NameOID  # noqa: PLC0415

    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn or cn)])
    builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(key.public_key())
               .serial_number(x509.random_serial_number()).not_valid_before(not_before).not_valid_after(not_after))
    if sans:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), critical=False)
    cert = builder.sign(key, hashes.SHA256())
    return (cert.public_bytes(serialization.Encoding.PEM),
            key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption()))


def tls_conversation(cert_pem: bytes, key_pem: bytes, sni: str, requests: list[tuple[bytes, bytes]]):
    """Run a real TLS 1.2 handshake in memory; return the wire records as [(sender, bytes)]."""
    with tempfile.TemporaryDirectory() as tmp:
        cert_file, key_file = Path(tmp, "c.pem"), Path(tmp, "k.pem")
        cert_file.write_bytes(cert_pem)
        key_file.write_bytes(key_pem)
        sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        sctx.maximum_version = ssl.TLSVersion.TLSv1_2
        sctx.load_cert_chain(cert_file, key_file)
    cctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    cctx.check_hostname = False
    cctx.verify_mode = ssl.CERT_NONE
    cctx.maximum_version = ssl.TLSVersion.TLSv1_2
    c_in, c_out, s_in, s_out = ssl.MemoryBIO(), ssl.MemoryBIO(), ssl.MemoryBIO(), ssl.MemoryBIO()
    client = cctx.wrap_bio(c_in, c_out, server_hostname=sni)
    server = sctx.wrap_bio(s_in, s_out, server_side=True)
    wire: list[tuple[str, bytes]] = []

    def pump():
        moved = False
        if data := c_out.read():
            wire.append(("c", data))
            s_in.write(data)
            moved = True
        if data := s_out.read():
            wire.append(("s", data))
            c_in.write(data)
            moved = True
        return moved

    for _ in range(20):
        for side in (client, server):
            try:
                side.do_handshake()
            except ssl.SSLWantReadError:
                pass
        if not pump() and client.version() and server.version():
            break
    for request, response in requests:
        client.write(request)
        pump()
        server.read(65536)
        server.write(response)
        pump()
        client.read(len(response) + 1024)
    return wire


# --- scenarios -----------------------------------------------------------------------------

def _http_req(method, host, path, ua, body=b"", extra=""):
    head = f"{method} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {ua}\r\nAccept: */*\r\n{extra}"
    if body:
        head += f"Content-Length: {len(body)}\r\nContent-Type: application/octet-stream\r\n"
    return head.encode() + b"\r\n" + body


def _http_resp(code, body=b"", ctype="text/html"):
    reason = {200: "OK", 204: "No Content", 404: "Not Found"}[code]
    return (f"HTTP/1.1 {code} {reason}\r\nServer: nginx\r\nContent-Type: {ctype}\r\n"
            f"Content-Length: {len(body)}\r\n\r\n").encode() + body


BROWSER_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
              "Chrome/131.0 Safari/537.36")


def scenario_baseline(cap: Capture):
    now = dt.datetime.fromtimestamp(BASE_TS, dt.UTC)
    ca_leaf = _make_cert("portal.example.org", issuer_cn="Example Lab Issuing CA 1",
                         not_before=now - dt.timedelta(days=60), not_after=now + dt.timedelta(days=300),
                         sans=["portal.example.org"])
    t = BASE_TS + 5
    for i in range(36):
        host = cap.rng.choice([WORKSTATION, TUNNELLER, DGA_HOST, EXFIL_HOST])
        name = cap.rng.choice(list(LEGIT))
        t = cap.dns(host, t, name, answers=[LEGIT[name]])
        if name == "portal.example.org":
            wire = tls_conversation(*ca_leaf, sni=name, requests=[(b"GET /home HTTP/1.1\r\n\r\n", b"x" * 4000)])
            cap.tcp_session(host, LEGIT[name], 443, t + 0.01, [(w, d, 0.02) for w, d in wire])
        else:
            body = (b"<html>" + b"lorem ipsum " * cap.rng.randint(50, 400) + b"</html>")
            cap.tcp_session(host, LEGIT[name], 80, t + 0.01, [
                ("c", _http_req("GET", name, f"/page/{i}", BROWSER_UA), 0.0),
                ("s", _http_resp(200, body), 0.05),
            ])
        t += cap.rng.uniform(120, 300)


def scenario_beacon(cap: Capture):
    t = BASE_TS + 600
    ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; Trident/7.0; rv:11.0) like Gecko"
    for i in range(45):
        if i % 5 == 0:
            cap.dns(COMPROMISED, t - 0.2, C2_DOMAIN, answers=[C2_IP], ttl=300)
        # "id=" prefix: a bare base64 body can start with "MZ" and be mistaken for an executable.
        body = b"id=" + base64.b64encode(cap.rng.randbytes(48))
        cap.tcp_session(COMPROMISED, C2_IP, 80, t, [
            ("c", _http_req("POST", C2_DOMAIN, "/gate.php", ua, body), 0.0),
            ("s", _http_resp(200, b"OK", "text/plain"), 0.12),
        ])
        t += 60 * (1 + cap.rng.uniform(-0.025, 0.025))


def scenario_self_signed_tls(cap: Capture):
    capture_time = dt.datetime.fromtimestamp(BASE_TS, dt.UTC)
    cert = _make_cert("localhost", issuer_cn=None, not_before=capture_time - dt.timedelta(days=400),
                      not_after=capture_time - dt.timedelta(days=35))
    t = BASE_TS + 900
    for _ in range(6):
        wire = tls_conversation(*cert, sni=C2_DOMAIN, requests=[(b"\x17task?", cap.rng.randbytes(300))])
        cap.tcp_session(COMPROMISED, C2_IP, 443, t, [(w, d, 0.05) for w, d in wire])
        t += cap.rng.uniform(400, 900)


def scenario_long_connection(cap: Capture):
    t0 = BASE_TS + 300
    exchanges = [("s", b"SSH-2.0-OpenSSH_9.6\r\n", 0.0), ("c", b"SSH-2.0-PuTTY_Release_0.81\r\n", 0.05),
                 ("c", cap.rng.randbytes(900), 0.05), ("s", cap.rng.randbytes(1100), 0.05)]
    for _ in range(int(2.5 * 3600 / 240)):
        exchanges.append(("c", cap.rng.randbytes(48), 240.0))
        exchanges.append(("s", cap.rng.randbytes(48), 0.04))
    cap.tcp_session(COMPROMISED, "192.0.2.10", 22, t0, exchanges)


def _b32(rng, n):
    return base64.b32encode(rng.randbytes(n)).decode().rstrip("=").lower()


def scenario_dns_tunnel(cap: Capture):
    t = BASE_TS + 3600
    for seq in range(250):
        qname = f"{_b32(cap.rng, 30)}.{seq:04d}.{TUNNEL_DOMAIN}"
        cap.dns(TUNNELLER, t, qname, qtype="TXT", answers=[_b32(cap.rng, 40)], ttl=0)
        t += cap.rng.uniform(0.4, 1.4)


def scenario_dga(cap: Capture):
    t = BASE_TS + 5400
    for _ in range(80):
        label = "".join(cap.rng.choice(string.ascii_lowercase + string.digits) for _ in range(cap.rng.randint(12, 18)))
        cap.dns(DGA_HOST, t, f"{label}.test", rcode=3)
        t += cap.rng.uniform(0.5, 2.0)
    # ...then one finally resolves and is contacted.
    cap.dns(DGA_HOST, t, "qz7xk2vmp9rt4w.test", answers=[C2_IP])


def scenario_exfil(cap: Capture):
    t = BASE_TS + 7200
    blob = cap.rng.randbytes(12 * 1024 * 1024)
    cap.tcp_session(EXFIL_HOST, EXFIL_DEST, 8080, t, [
        ("c", _http_req("POST", EXFIL_DEST, "/upload/q4-finance.tar.gz", "curl/8.5.0", blob), 0.0),
        ("s", _http_resp(204), 0.3),
    ], mss=1448)


def scenario_port_scan(cap: Capture):
    t = BASE_TS + 4200
    ports = sorted(cap.rng.sample(range(1, 10000), 297) + [22, 80, 443])
    for port in ports:
        cap.syn_probe(SCANNER, SERVER, port, t, "open" if port in (22, 80, 443) else "closed")
        t += cap.rng.uniform(0.01, 0.05)
    for last in range(1, 63):
        cap.syn_probe(SCANNER, f"10.20.0.{last + 100}", 445, t, "filtered")
        t += 0.02


def scenario_brute_force(cap: Capture):
    t = BASE_TS + 6000
    for _ in range(80):
        cap.tcp_session(BRUTE, SERVER, 22, t, [
            ("s", b"SSH-2.0-OpenSSH_9.6\r\n", 0.0),
            ("c", b"SSH-2.0-libssh2_1.11.0\r\n", 0.01),
            ("c", cap.rng.randbytes(700), 0.01),
            ("s", cap.rng.randbytes(900), 0.02),
            ("c", cap.rng.randbytes(400), 0.05),
            ("s", cap.rng.randbytes(80), 0.3),
        ])
        t += cap.rng.uniform(1.5, 3.0)


def scenario_exe_download(cap: Capture):
    t = BASE_TS + 2700
    pe = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00" + b"\x00" * 44 + b"\x80\x00\x00\x00"
    pe += b"\x0e\x1f\xba\x0e\x00\xb4\x09\xcd\x21This program cannot be run in DOS mode.\r\r\n$" + b"\x00" * 60
    pe += b"PE\x00\x00" + cap.rng.randbytes(40000)
    ua = "Mozilla/5.0 (Windows NT; Windows NT 10.0; en-US) WindowsPowerShell/5.1.19041.4648"
    cap.tcp_session(WORKSTATION, PAYLOAD_IP, 80, t, [
        ("c", _http_req("GET", PAYLOAD_IP, "/dl/invoice_2026-11.exe", ua), 0.0),
        ("s", _http_resp(200, pe, "application/octet-stream"), 0.2),
    ])


SCENARIOS = {
    "baseline": scenario_baseline,
    "beacon": scenario_beacon,
    "self_signed_tls": scenario_self_signed_tls,
    "long_connection": scenario_long_connection,
    "dns_tunnel": scenario_dns_tunnel,
    "dga": scenario_dga,
    "exfil": scenario_exfil,
    "port_scan": scenario_port_scan,
    "brute_force": scenario_brute_force,
    "exe_download": scenario_exe_download,
}


def generate(path, scenarios=None, seed: int = 7) -> dict:
    cap = Capture(seed)
    chosen = scenarios or list(SCENARIOS)
    for name in chosen:
        SCENARIOS[name](cap)
    cap.write(path)
    return {"path": str(path), "packets": len(cap.packets), "scenarios": chosen}
