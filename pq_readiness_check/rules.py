"""Deterministic readiness rules. Same input, same rating. No AI, no scoring weights.

The rating is about the KEY EXCHANGE (the "harvest now, decrypt later" risk),
because hybrid post-quantum key exchange is deployable today. Certificate
(authentication) algorithms are reported as information only: public
post-quantum certificates are not yet generally available.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import List

GREEN, AMBER, RED, GREY = "GREEN", "AMBER", "RED", "GREY"
LEGACY_PROTOCOLS = {"SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}
WEAK_SIG_MARKERS = ("md5", "sha1WithRSA", "sha1")

RULES = {
    "R1": "No TLS session could be established on the port: rating GREY (could not check; not a pass).",
    "R2": "Local OpenSSL cannot offer a hybrid post-quantum group, so hybrid support cannot be tested: rating GREY.",
    "R3": "Legacy protocol (SSLv3, TLS 1.0 or 1.1) negotiated, or a TLS 1.2 session with no forward secrecy (no ephemeral key): rating RED.",
    "R4": "Leaf certificate uses RSA below 2048 bits, or an MD5 or SHA-1 signature: rating RED.",
    "R5": "A hybrid post-quantum key exchange group (for example X25519MLKEM768) was negotiated or accepted: rating GREEN.",
    "R6": "TLS 1.3 with classical key exchange only, hybrid group not accepted: rating AMBER.",
    "R7": "TLS 1.2 negotiated with classical forward secrecy, hybrid group not accepted: rating AMBER (hybrid groups need TLS 1.3).",
    "I1": "Information only: the certificate and signature algorithms are classical (RSA, ECDSA or EdDSA). This is normal today and does not change the rating.",
    "I2": "Information only: the certificate expires within 30 days.",
}


@dataclass
class Rating:
    level: str
    headline: str
    rules: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)

    def to_dict(self):
        return {"level": self.level, "headline": self.headline, "rules": self.rules, "notes": self.notes}


def rate(host_result, now=None) -> Rating:
    """host_result is a pq_readiness_check.handshake.HostResult (or a dict with the same fields)."""
    r = host_result if isinstance(host_result, dict) else host_result.to_dict()
    probes = r.get("probes") or []
    default = next((p for p in probes if p["name"] == "default"), None)
    cert = r.get("cert")
    rules, notes = [], []

    if not default or not default.get("ok"):
        err = (default or {}).get("error") or "no handshake"
        return Rating(GREY, "Could not check this domain", ["R1"], [f"Reason: {err}"])

    proto = default.get("protocol") or ""
    group = (default.get("group") or "")
    source = default.get("group_source")

    if proto in LEGACY_PROTOCOLS:
        return Rating(RED, "Legacy TLS protocol in use", ["R3"], [f"Negotiated {proto}."])
    if proto == "TLSv1.2" and not default.get("group"):
        return Rating(RED, "TLS 1.2 without forward secrecy", ["R3"], ["No ephemeral key exchange was reported."])

    if cert:
        fam, bits, sig = cert.get("key_family"), cert.get("key_bits"), (cert.get("sig_alg") or "").lower()
        if (fam == "RSA" and bits and bits < 2048) or any(m.lower() in sig for m in ("md5", "sha1")):
            return Rating(RED, "Weak certificate", ["R4"], [f"Key: {cert.get('key_type')}; signature: {cert.get('sig_alg')}."])

    if r.get("hybrid_accepted") is True:
        rules.append("R5")
        notes.append(f"Hybrid group in use or accepted: {r.get('hybrid_group')}.")
        rating = Rating(GREEN, "Hybrid post-quantum key exchange accepted", rules, notes)
    elif r.get("hybrid_accepted") is None:
        return Rating(GREY, "Hybrid support could not be tested from this machine", ["R2"],
                      ["Install OpenSSL 3.5 or newer (it includes ML-KEM) and run again."])
    elif proto == "TLSv1.3":
        rating = Rating(AMBER, "Modern TLS, classical key exchange only", ["R6"],
                        [f"Negotiated group: {group or 'unknown'}. Traffic recorded today could be decrypted by a future quantum computer."])
    else:
        rating = Rating(AMBER, "TLS 1.2 with classical key exchange", ["R7"],
                        [f"Negotiated key exchange: {group or 'unknown'}. Hybrid groups need TLS 1.3."])

    if cert and cert.get("key_family") in ("RSA", "EC", "EdDSA"):
        rating.rules.append("I1")
        rating.notes.append(f"Certificate: {cert.get('key_type')}, signed with {cert.get('sig_alg')} (classical).")
    if cert and cert.get("not_after"):
        try:
            import datetime as dt
            exp = dt.datetime.strptime(" ".join(cert["not_after"].split()), "%b %d %H:%M:%S %Y GMT").replace(tzinfo=dt.timezone.utc)
            days = (exp - (now or dt.datetime.now(dt.timezone.utc))).days
            if days < 30:
                rating.rules.append("I2")
                rating.notes.append(f"Certificate expires in {days} days ({cert['not_after']}).")
        except ValueError:
            pass
    return rating
