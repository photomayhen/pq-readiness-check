# pq-readiness-check

**Status: v0.1 prototype.** Open source (MIT). Author: Oscar Lopez.

A small, open, passive post-quantum readiness check for small organisations and their suppliers. You give it your own domains and your suppliers' domains. It makes ordinary TLS handshakes, reports in plain language which connections already use a **hybrid post-quantum key exchange** and which do not, and gives you a starter supplier questionnaire and sample contract clauses to ask for the rest.

It is the first working piece of a larger open toolkit that I am proposing for the Mozilla Foundation Fellowship 2027-28: a passive scanner, a supplier questionnaire with a cryptographic bill-of-materials template, and an open clause library. Rules decide, AI does not score, and a person signs the contract.

## Why

Attackers can record encrypted traffic today and decrypt it once a large quantum computer exists ("harvest now, decrypt later"). Large organisations hire consultancies to plan the move. Small organisations (NGOs, clinics, co-ops, small suppliers) usually get a vendor's PDF or nothing. Hybrid key exchange such as X25519MLKEM768 in TLS 1.3 can already be switched on by many services, so a small organisation can check, for free and by itself, who has done it.

## Quick start

Requirements: Python 3.9 or newer and **OpenSSL 3.5 or newer** on your PATH (3.5 includes ML-KEM). No Python packages are needed.

```bash
git clone https://github.com/photomayhen/pq-readiness-check
cd pq-readiness-check
python3 -m pq_readiness_check --confirm-authorised --out my-report example.org supplier.example
# or from a CSV with a "domain" column and an optional "relationship" column (own, supplier)
python3 -m pq_readiness_check --confirm-authorised --csv examples/domains.csv --out my-report
# starter questionnaire and contract clause templates
python3 -m pq_readiness_check --write-templates ./templates-out
python3 -m unittest discover -s tests
```

Output: `my-report.md` (plain-language report) and `my-report.json` (same data for other tools). A real sample is in `examples/`. It was generated on 16 Dec 2026 from a cloud server whose network path may differ from yours, and it includes an oscarlopez.ch result (AMBER: classical key exchange only, which is exactly the kind of gap the tool is meant to show). Public page and source download: https://oqi.oscarlopez.ch/pq-readiness-check/

## What it does

For each domain (port 443 unless you write `domain:port`) it makes **at most three ordinary TLS handshakes** with `openssl s_client`:

1. **default**: the client's normal offer. OpenSSL 3.5 offers X25519MLKEM768 first. Records the TLS version, the negotiated key exchange group, the cipher suite, and the certificate's key type and signature algorithm.
2. **hybrid-only** (only if step 1 did not already negotiate a hybrid group): offers only X25519MLKEM768 on TLS 1.3 to see whether the server accepts it.
3. **classical-only**: offers only X25519, secp256r1 and secp384r1, to record whether the server still accepts classical groups.

Then fixed rules (below) turn the facts into a rating: GREEN, AMBER, RED or GREY.

If your OpenSSL cannot offer a hybrid group, the tool says so (GREY, rule R2) instead of guessing.

## Ethics policy

- **Scan only domains that you own or with which you have a business relationship** (your own services and your suppliers). Tell your suppliers before you scan them.
- **Handshake only.** No vulnerability probing, no malformed packets, no authentication attempts, no application data, no crawling. At most three handshakes per domain, one second apart between domains, 50 domains per run by default.
- The tool refuses to run unless you pass `--confirm-authorised`.
- Results are written only to your own machine. The tool sends nothing to the author or anyone else.
- Please do not use it to build lists of other people's weaknesses.

## The rating rules (deterministic, no AI)

The rating is about the **key exchange**, because that is where harvest-now-decrypt-later applies and where hybrid post-quantum protection can be deployed today. The same input always gives the same rating.

| Rule | Condition | Rating |
|---|---|---|
| R1 | No TLS session could be established | GREY (could not check, not a pass) |
| R2 | Local OpenSSL cannot offer a hybrid group, so it cannot be tested | GREY |
| R3 | Legacy protocol (SSLv3, TLS 1.0, 1.1), or TLS 1.2 with no ephemeral key exchange | RED |
| R4 | Leaf certificate: RSA below 2048 bits, or MD5 or SHA-1 signature | RED |
| R5 | A hybrid post-quantum group (e.g. X25519MLKEM768) was negotiated or accepted | GREEN |
| R6 | TLS 1.3, classical key exchange only | AMBER |
| R7 | TLS 1.2 with classical forward secrecy, hybrid not accepted | AMBER |
| I1 | Information only: certificate and signature algorithms are classical (RSA, ECDSA, EdDSA) | no change |
| I2 | Information only: certificate expires within 30 days | no change |

The rules live in `pq_readiness_check/rules.py` and are covered by tests in `tests/`.

## Limits (please read)

- This is a **v0.1 prototype**. It has been run on a handful of public domains and has unit tests for parsing and rules. It has no users yet, and no independent review. It was written with AI coding assistance and checked by its author; please review it before relying on it.
- It sees only the public TLS endpoint on one port. It says nothing about VPNs, email, internal systems, stored data, firmware, or software signing.
- It cannot know what a supplier encrypts or for how long the data must stay secret. That is what the questionnaire is for.
- Certificates and signatures are classical almost everywhere today. This tool reports them but does not rate them.
- Results can differ by network, location and CDN, and servers change. A GREEN result is a statement about one connection setup, not a certification.
- It relies on the output text of `openssl s_client` (tested with OpenSSL 3.5.10). Other versions may print differently and show as GREY.
- Whether outside-in scan results predict a supplier's real readiness is an open research question. Validating that is a planned milestone, not something this prototype shows.

## Templates

- `pq_readiness_check/templates/supplier_questionnaire.md`: 17 starter questions on data shelf-life, where cryptography is used, inventory (CBOM/SBOM), the post-quantum plan, long-lived devices and evidence.
- `pq_readiness_check/templates/contract_clauses.md`: five sample clauses (roadmap, hybrid key exchange, cryptographic inventory, crypto-agility, long-lived devices and audit). Drafting aids, not legal advice.

## Roadmap

This matches the milestones in my Fellowship Letter of Intent. Dates for 2027 are plans, not promises.

- **Now (Dec 2026): v0.1 prototype**: passive handshake checks, fixed rules, report, questionnaire and clause starters (this repository).
- **Q1 (Jun-Aug 2027)**: co-design with 5 to 8 small organisations; publish the threat model, the open scoring rules and a scanning ethics policy; harden the scanner (more OpenSSL versions, better error handling, CSV and report improvements).
- **Q2 (Sep-Nov 2027)**: supplier questionnaire and bill-of-materials template, first real checks with partner organisations.
- **Q3 (Dec 2027-Feb 2028)**: open clause library reviewed by volunteer legal and security practitioners; validation study of scan results against supplier-confirmed readiness; open threat-timeline dataset.
- **Q4 (Mar-May 2028)**: version 1.0, documentation, workshop kit, translations, and community governance with named maintainers and a non-profit host.

## Contributing

Issues and pull requests are welcome, especially: parsing for other OpenSSL versions, clearer plain-language wording, translations of the questionnaire, and review of the clauses by lawyers and cryptographers.

## Licence

MIT. See `LICENSE`. Copyright (c) 2026 Oscar Lopez. No warranty.
