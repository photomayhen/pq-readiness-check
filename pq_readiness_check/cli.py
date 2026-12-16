"""Command line interface."""
from __future__ import annotations

import argparse
import csv
import pathlib
import re
import sys
import time

from . import __version__
from .handshake import check_host, openssl_path, openssl_version
from .rules import rate
from . import report

POLICY = """ETHICS POLICY: scan only domains that you own or with which you have a business relationship
(for example your own services and your suppliers). This tool makes ordinary TLS handshakes only
(at most three per domain). It does no vulnerability probing. Tell your suppliers before you scan them.
Pass --confirm-authorised to confirm that every domain in this run meets that policy."""

HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")


def parse_target(raw: str):
    s = raw.strip()
    s = re.sub(r"^[a-z]+://", "", s)
    s = s.split("/")[0]
    port = 443
    if ":" in s:
        s, p = s.rsplit(":", 1)
        port = int(p)
    if not HOST_RE.match(s):
        raise ValueError(f"not a valid domain name: {raw!r}")
    return s.lower(), port


def read_csv(path: str):
    out = []
    with open(path, newline="", encoding="utf-8") as f:
        rows = list(csv.reader(f))
    if not rows:
        return out
    header = [h.strip().lower() for h in rows[0]]
    has_header = "domain" in header
    idx = header.index("domain") if has_header else 0
    rel = header.index("relationship") if has_header and "relationship" in header else None
    for row in rows[1 if has_header else 0:]:
        if not row or not row[idx].strip() or row[idx].strip().startswith("#"):
            continue
        out.append((row[idx], row[rel].strip() if rel is not None and len(row) > rel else None))
    return out


def write_templates(dest: str):
    src = pathlib.Path(__file__).parent / "templates"
    d = pathlib.Path(dest)
    d.mkdir(parents=True, exist_ok=True)
    for f in sorted(src.glob("*.md")):
        (d / f.name).write_text(f.read_text(encoding="utf-8"), encoding="utf-8")
        print(f"wrote {d / f.name}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="pq-readiness-check",
                                 description="Passive post-quantum readiness check for your own domains and your suppliers' domains (v0.1 prototype).")
    ap.add_argument("domains", nargs="*", help="domains to check, e.g. example.org or example.org:8443")
    ap.add_argument("--csv", help="CSV file with a 'domain' column and an optional 'relationship' column (own, supplier)")
    ap.add_argument("--confirm-authorised", action="store_true", help="confirm you own these domains or have a business relationship with their operators")
    ap.add_argument("--out", default="pq-report", help="output file prefix (writes PREFIX.md and PREFIX.json)")
    ap.add_argument("--timeout", type=int, default=15, help="seconds per handshake (default 15)")
    ap.add_argument("--delay", type=float, default=1.0, help="seconds to wait between domains (default 1)")
    ap.add_argument("--max-domains", type=int, default=50)
    ap.add_argument("--write-templates", metavar="DIR", help="write the supplier questionnaire and contract clause templates to DIR and exit")
    ap.add_argument("--version", action="version", version=f"pq-readiness-check {__version__} (v0.1 prototype)")
    a = ap.parse_args(argv)

    if a.write_templates:
        write_templates(a.write_templates)
        return 0

    targets = [(d, None) for d in a.domains]
    if a.csv:
        targets += read_csv(a.csv)
    if not targets:
        ap.print_usage(sys.stderr)
        print(POLICY, file=sys.stderr)
        return 2
    if not a.confirm_authorised:
        print(POLICY, file=sys.stderr)
        return 2
    if not openssl_path():
        print("openssl was not found on PATH.", file=sys.stderr)
        return 2
    if len(targets) > a.max_domains:
        print(f"Refusing to check {len(targets)} domains (limit {a.max_domains}; change with --max-domains).", file=sys.stderr)
        return 2

    results = []
    for i, (raw, rel) in enumerate(targets):
        try:
            host, port = parse_target(raw)
        except ValueError as e:
            print(f"skipping: {e}", file=sys.stderr)
            continue
        print(f"[{i+1}/{len(targets)}] {host}:{port}", file=sys.stderr)
        hr = check_host(host, port, a.timeout)
        d = hr.to_dict()
        d["relationship"] = rel
        d["rating"] = rate(d).to_dict()
        results.append(d)
        if i < len(targets) - 1:
            time.sleep(a.delay)

    doc = report.build(results, {"openssl": openssl_version()})
    pathlib.Path(a.out + ".json").write_text(report.to_json(doc), encoding="utf-8")
    md = report.to_markdown(doc)
    pathlib.Path(a.out + ".md").write_text(md, encoding="utf-8")
    print(f"wrote {a.out}.md and {a.out}.json", file=sys.stderr)
    return 0
