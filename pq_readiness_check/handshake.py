"""Passive TLS handshakes through the local `openssl s_client` binary.

Ethics: this module only performs ordinary TLS handshakes (a client hello, the
server's answer, then close). It sends no application data, no malformed
packets and no exploit attempts. At most three handshakes are made per host.
"""
from __future__ import annotations

import re
import shutil
import subprocess
from dataclasses import dataclass, field, asdict
from typing import Optional

HYBRID_GROUPS = ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "X448MLKEM1024")
CLASSICAL_GROUPS = "X25519:secp256r1:secp384r1"


def openssl_path() -> Optional[str]:
    return shutil.which("openssl")


def openssl_version() -> str:
    exe = openssl_path()
    if not exe:
        return "not found"
    out = subprocess.run([exe, "version"], capture_output=True, text=True, timeout=10)
    return out.stdout.strip()


def local_supports_hybrid() -> bool:
    """True if the local OpenSSL can offer a hybrid ML-KEM group (OpenSSL 3.5 or newer)."""
    exe = openssl_path()
    if not exe:
        return False
    out = subprocess.run([exe, "list", "-tls-groups"], capture_output=True, text=True, timeout=10)
    return "X25519MLKEM768" in (out.stdout + out.stderr)


@dataclass
class Probe:
    """Result of one handshake."""
    name: str
    ok: bool = False
    protocol: Optional[str] = None
    cipher: Optional[str] = None
    group: Optional[str] = None          # negotiated key exchange group, if reported
    group_source: Optional[str] = None   # "tls13-group" or "temp-key"
    error: Optional[str] = None


@dataclass
class CertInfo:
    subject: Optional[str] = None
    issuer: Optional[str] = None
    key_type: Optional[str] = None       # e.g. "RSA 2048 bit", "EC prime256v1", "ML-DSA-65"
    key_family: Optional[str] = None     # RSA | EC | EdDSA | PQ | OTHER
    key_bits: Optional[int] = None
    sig_alg: Optional[str] = None        # signature algorithm of the leaf certificate
    not_after: Optional[str] = None
    peer_signature_type: Optional[str] = None
    verify: Optional[str] = None


@dataclass
class HostResult:
    host: str
    port: int
    probes: list = field(default_factory=list)
    cert: Optional[CertInfo] = None
    hybrid_accepted: Optional[bool] = None   # None = could not be determined
    hybrid_group: Optional[str] = None
    classical_accepted: Optional[bool] = None

    def to_dict(self):
        return asdict(self)


_RE_PROTO = re.compile(r"^\s*Protocol\s*:\s*(\S+)", re.M)
_RE_CIPHER = re.compile(r"(?:Cipher is |^\s*Cipher\s*:\s*)(\S+)", re.M)
_RE_GROUP13 = re.compile(r"Negotiated TLS1\.3 group:\s*(\S+)")
_RE_TEMPKEY = re.compile(r"(?:Server|Peer) Temp Key:\s*([^\n]+)")
_RE_PKEY = re.compile(r"^\s*0 s:(?P<s>.*)\n\s*i:(?P<i>.*)\n\s*a:PKEY:\s*(?P<k>[^;]+);\s*sigalg:\s*(?P<sig>[^\n]+)\n\s*v:NotBefore:[^;]*;\s*NotAfter:\s*(?P<na>[^\n]+)", re.M)
_RE_PEERSIG = re.compile(r"Peer signature type:\s*(\S+)")
_RE_VERIFY = re.compile(r"Verification:\s*(.+)")


def parse_probe(name: str, text: str) -> Probe:
    """Parse the text printed by `openssl s_client` for one handshake."""
    p = Probe(name=name)
    proto = _RE_PROTO.search(text)
    cipher = _RE_CIPHER.search(text)
    if proto and cipher and "(NONE)" not in cipher.group(1) and "NONE" != cipher.group(1):
        p.ok = True
        p.protocol = proto.group(1)
        p.cipher = cipher.group(1)
        g13 = _RE_GROUP13.search(text)
        tk = _RE_TEMPKEY.search(text)
        if g13:
            p.group, p.group_source = g13.group(1), "tls13-group"
        elif tk:
            p.group, p.group_source = tk.group(1).strip(), "temp-key"
    else:
        p.error = _short_error(text)
    return p


def _short_error(text: str) -> str:
    low_all = text.lower()
    if "alert handshake failure" in low_all or "alert protocol version" in low_all:
        return "server rejected the offered groups or protocol versions (TLS alert)"
    if "timed out" in low_all:
        return "timed out"
    if "name or service not known" in low_all or "nodename nor servname" in low_all:
        return "domain name did not resolve"
    if "unexpected eof" in low_all:
        return "connection closed before a TLS session was set up (no TLS service on this port, or the network blocked it)"
    if "connection refused" in low_all:
        return "connection refused on this port"
    for line in text.splitlines():
        low = line.lower()
        if any(k in low for k in ("alert", "errno", "refused", "no route", "timed out", "unreachable",
                                   "name or service not known", "nodename nor servname", "handshake failure",
                                   "unsupported", "no protocols available", "wrong version", "unexpected eof", "connect:")):
            return line.strip()[:200]
    return "no TLS session established"


def parse_cert(text: str) -> Optional[CertInfo]:
    m = _RE_PKEY.search(text)
    if not m:
        return None
    c = CertInfo(subject=m.group("s").strip(), issuer=m.group("i").strip(), sig_alg=m.group("sig").strip(),
                 not_after=m.group("na").strip())
    k = m.group("k").strip()
    c.key_type = k
    up = k.upper()
    bits = re.search(r"(\d{3,5})\s*\(?bit", k)
    if bits:
        c.key_bits = int(bits.group(1))
    if up.startswith("RSA"):
        c.key_family = "RSA"
    elif up.startswith("EC") or "PRIME" in up or "SECP" in up:
        c.key_family = "EC"
    elif "ED25519" in up or "ED448" in up:
        c.key_family = "EdDSA"
    elif "ML-DSA" in up or "SLH-DSA" in up or "DILITHIUM" in up or "SPHINCS" in up:
        c.key_family = "PQ"
    else:
        c.key_family = "OTHER"
    ps = _RE_PEERSIG.search(text)
    if ps:
        c.peer_signature_type = ps.group(1)
    v = _RE_VERIFY.search(text)
    if v:
        c.verify = v.group(1).strip()
    return c


def _run(host: str, port: int, extra: list, timeout: int = 15) -> str:
    exe = openssl_path()
    if not exe:
        raise RuntimeError("openssl not found on PATH")
    cmd = [exe, "s_client", "-connect", f"{host}:{port}", "-servername", host, "-showcerts"] + extra
    try:
        out = subprocess.run(cmd, input="", capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return "timed out"
    return out.stdout + "\n" + out.stderr


def check_host(host: str, port: int = 443, timeout: int = 15) -> HostResult:
    """Run at most three ordinary handshakes against host:port."""
    res = HostResult(host=host, port=port)
    can_hybrid = local_supports_hybrid()

    text1 = _run(host, port, [], timeout)
    p1 = parse_probe("default", text1)
    res.probes.append(p1)
    if not p1.ok:
        return res
    res.cert = parse_cert(text1)

    if p1.group and any(h.lower() == p1.group.lower() for h in HYBRID_GROUPS):
        res.hybrid_accepted, res.hybrid_group = True, p1.group
    elif can_hybrid:
        p2 = parse_probe("hybrid-only", _run(host, port, ["-tls1_3", "-groups", "X25519MLKEM768"], timeout))
        res.probes.append(p2)
        if p2.ok and p2.group and "MLKEM" in p2.group.upper():
            res.hybrid_accepted, res.hybrid_group = True, p2.group
        else:
            res.hybrid_accepted = False
    else:
        res.hybrid_accepted = None  # local OpenSSL cannot offer hybrid groups

    p3 = parse_probe("classical-only", _run(host, port, ["-groups", CLASSICAL_GROUPS], timeout))
    res.probes.append(p3)
    res.classical_accepted = p3.ok
    return res
