"""Plain-language Markdown report and JSON output."""
from __future__ import annotations

import datetime as dt
import json

from . import __version__
from .rules import RULES, GREEN, AMBER, RED, GREY

ICON = {GREEN: "GREEN", AMBER: "AMBER", RED: "RED", GREY: "GREY"}
MEANING = {
    GREEN: "Connections to this domain can use a hybrid post-quantum key exchange. Recorded traffic is protected against a future quantum computer.",
    AMBER: "Connections are encrypted with today's classical key exchange only. Anyone recording the traffic now could, in principle, decrypt it once a large quantum computer exists. Ask the operator for their hybrid post-quantum plan and date.",
    RED: "A basic weakness was found before quantum even matters. Fix this first.",
    GREY: "This tool could not check the domain. That is not a pass. Ask the operator directly.",
}


def build(results: list, meta: dict) -> dict:
    return {
        "tool": "pq-readiness-check",
        "version": __version__,
        "status": "v0.1 prototype",
        "generated_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "openssl": meta.get("openssl"),
        "rules": RULES,
        "results": results,
    }


def to_json(doc: dict) -> str:
    return json.dumps(doc, indent=2, ensure_ascii=False)


def to_markdown(doc: dict) -> str:
    res = doc["results"]
    counts = {k: sum(1 for r in res if r["rating"]["level"] == k) for k in (GREEN, AMBER, RED, GREY)}
    L = []
    L.append("# Post-quantum readiness check")
    L.append("")
    L.append(f"*pq-readiness-check {doc['version']} ({doc['status']}) | generated {doc['generated_utc']} | {doc['openssl']}*")
    L.append("")
    L.append("Passive TLS handshakes only. Nothing was probed for vulnerabilities, nothing was sent to the servers other than a normal connection setup.")
    L.append("")
    L.append("## Summary")
    L.append("")
    L.append(f"- Domains checked: {len(res)}")
    L.append(f"- GREEN (hybrid post-quantum key exchange): {counts[GREEN]}")
    L.append(f"- AMBER (classical key exchange only): {counts[AMBER]}")
    L.append(f"- RED (basic weakness): {counts[RED]}")
    L.append(f"- GREY (could not check): {counts[GREY]}")
    L.append("")
    L.append("| Domain | Relationship | Rating | TLS | Key exchange | Certificate |")
    L.append("|---|---|---|---|---|---|")
    for r in res:
        d = next((p for p in r["probes"] if p["name"] == "default" and p["ok"]), None)
        c = r.get("cert") or {}
        L.append("| {h} | {rel} | {lvl} | {tls} | {kx} | {cert} |".format(
            h=r["host"], rel=r.get("relationship") or "-", lvl=r["rating"]["level"],
            tls=(d or {}).get("protocol") or "-", kx=(d or {}).get("group") or "-",
            cert=(f"{c.get('key_type')}; {c.get('sig_alg')}" if c else "-")))
    L.append("")
    L.append("## Domain by domain")
    for r in res:
        rt = r["rating"]
        L.append("")
        L.append(f"### {r['host']}: {rt['level']}. {rt['headline']}")
        L.append("")
        L.append(MEANING[rt["level"]])
        L.append("")
        for n in rt["notes"]:
            L.append(f"- {n}")
        L.append(f"- Rules applied: {', '.join(rt['rules'])}")
        if r["probes"]:
            L.append("- Handshakes made: " + "; ".join(
                f"{p['name']}: " + (f"{p['protocol']} / {p['group'] or 'no group reported'}" if p["ok"] else f"failed ({p['error']})")
                for p in r["probes"]))
    L.append("")
    L.append("## What the ratings mean (rules, not AI)")
    L.append("")
    for k, v in RULES.items():
        L.append(f"- **{k}**: {v}")
    L.append("")
    L.append("## Limits of this check")
    L.append("")
    L.append("- It only sees the public TLS endpoint on one port. It says nothing about VPNs, email, internal systems, stored data, firmware or software signing.")
    L.append("- It cannot see what a supplier encrypts or how long that data must stay secret. Use the supplier questionnaire for that.")
    L.append("- Certificates and signatures are still classical everywhere. That is informational here.")
    L.append("- A GREEN result is a statement about one connection setup, not a security certification.")
    L.append("- Different networks and CDNs can answer differently. Re-run from your own network before relying on a result.")
    L.append("")
    return "\n".join(L)
