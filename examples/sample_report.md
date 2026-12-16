# Post-quantum readiness check

*pq-readiness-check 0.1.0 (v0.1 prototype) | generated 2026-12-16T19:16:31Z | OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026)*

Passive TLS handshakes only. Nothing was probed for vulnerabilities, nothing was sent to the servers other than a normal connection setup.

## Summary

- Domains checked: 6
- GREEN (hybrid post-quantum key exchange): 4
- AMBER (classical key exchange only): 2
- RED (basic weakness): 0
- GREY (could not check): 0

| Domain | Relationship | Rating | TLS | Key exchange | Certificate |
|---|---|---|---|---|---|
| oscarlopez.ch | own | AMBER | TLSv1.3 | X25519, 253 bits | RSA, 2048 (bit); sha256WithRSAEncryption |
| cloudflare.com | supplier | GREEN | TLSv1.3 | X25519MLKEM768 | EC, (prime256v1); ecdsa-with-SHA256 |
| google.com | supplier | GREEN | TLSv1.3 | X25519MLKEM768 | EC, (prime256v1); sha256WithRSAEncryption |
| github.com | supplier | AMBER | TLSv1.3 | X25519, 253 bits | EC, (prime256v1); ecdsa-with-SHA256 |
| example.com | supplier | GREEN | TLSv1.3 | X25519MLKEM768 | EC, (prime256v1); ecdsa-with-SHA256 |
| wikipedia.org | supplier | GREEN | TLSv1.3 | X25519MLKEM768 | EC, (prime256v1); ecdsa-with-SHA384 |

## Domain by domain

### oscarlopez.ch: AMBER. Modern TLS, classical key exchange only

Connections are encrypted with today's classical key exchange only. Anyone recording the traffic now could, in principle, decrypt it once a large quantum computer exists. Ask the operator for their hybrid post-quantum plan and date.

- Negotiated group: X25519, 253 bits. Traffic recorded today could be decrypted by a future quantum computer.
- Certificate: RSA, 2048 (bit), signed with sha256WithRSAEncryption (classical).
- Rules applied: R6, I1
- Handshakes made: default: TLSv1.3 / X25519, 253 bits; hybrid-only: failed (server rejected the offered groups or protocol versions (TLS alert)); classical-only: TLSv1.3 / X25519, 253 bits

### cloudflare.com: GREEN. Hybrid post-quantum key exchange accepted

Connections to this domain can use a hybrid post-quantum key exchange. Recorded traffic is protected against a future quantum computer.

- Hybrid group in use or accepted: X25519MLKEM768.
- Certificate: EC, (prime256v1), signed with ecdsa-with-SHA256 (classical).
- Rules applied: R5, I1
- Handshakes made: default: TLSv1.3 / X25519MLKEM768; classical-only: TLSv1.3 / X25519, 253 bits

### google.com: GREEN. Hybrid post-quantum key exchange accepted

Connections to this domain can use a hybrid post-quantum key exchange. Recorded traffic is protected against a future quantum computer.

- Hybrid group in use or accepted: X25519MLKEM768.
- Certificate: EC, (prime256v1), signed with sha256WithRSAEncryption (classical).
- Rules applied: R5, I1
- Handshakes made: default: TLSv1.3 / X25519MLKEM768; classical-only: TLSv1.3 / X25519, 253 bits

### github.com: AMBER. Modern TLS, classical key exchange only

Connections are encrypted with today's classical key exchange only. Anyone recording the traffic now could, in principle, decrypt it once a large quantum computer exists. Ask the operator for their hybrid post-quantum plan and date.

- Negotiated group: X25519, 253 bits. Traffic recorded today could be decrypted by a future quantum computer.
- Certificate: EC, (prime256v1), signed with ecdsa-with-SHA256 (classical).
- Rules applied: R6, I1
- Handshakes made: default: TLSv1.3 / X25519, 253 bits; hybrid-only: failed (server rejected the offered groups or protocol versions (TLS alert)); classical-only: TLSv1.3 / X25519, 253 bits

### example.com: GREEN. Hybrid post-quantum key exchange accepted

Connections to this domain can use a hybrid post-quantum key exchange. Recorded traffic is protected against a future quantum computer.

- Hybrid group in use or accepted: X25519MLKEM768.
- Certificate: EC, (prime256v1), signed with ecdsa-with-SHA256 (classical).
- Rules applied: R5, I1
- Handshakes made: default: TLSv1.3 / X25519MLKEM768; classical-only: TLSv1.3 / X25519, 253 bits

### wikipedia.org: GREEN. Hybrid post-quantum key exchange accepted

Connections to this domain can use a hybrid post-quantum key exchange. Recorded traffic is protected against a future quantum computer.

- Hybrid group in use or accepted: X25519MLKEM768.
- Certificate: EC, (prime256v1), signed with ecdsa-with-SHA384 (classical).
- Rules applied: R5, I1
- Handshakes made: default: TLSv1.3 / X25519MLKEM768; classical-only: TLSv1.3 / X25519, 253 bits

## What the ratings mean (rules, not AI)

- **R1**: No TLS session could be established on the port: rating GREY (could not check; not a pass).
- **R2**: Local OpenSSL cannot offer a hybrid post-quantum group, so hybrid support cannot be tested: rating GREY.
- **R3**: Legacy protocol (SSLv3, TLS 1.0 or 1.1) negotiated, or a TLS 1.2 session with no forward secrecy (no ephemeral key): rating RED.
- **R4**: Leaf certificate uses RSA below 2048 bits, or an MD5 or SHA-1 signature: rating RED.
- **R5**: A hybrid post-quantum key exchange group (for example X25519MLKEM768) was negotiated or accepted: rating GREEN.
- **R6**: TLS 1.3 with classical key exchange only, hybrid group not accepted: rating AMBER.
- **R7**: TLS 1.2 negotiated with classical forward secrecy, hybrid group not accepted: rating AMBER (hybrid groups need TLS 1.3).
- **I1**: Information only: the certificate and signature algorithms are classical (RSA, ECDSA or EdDSA). This is normal today and does not change the rating.
- **I2**: Information only: the certificate expires within 30 days.

## Limits of this check

- It only sees the public TLS endpoint on one port. It says nothing about VPNs, email, internal systems, stored data, firmware or software signing.
- It cannot see what a supplier encrypts or how long that data must stay secret. Use the supplier questionnaire for that.
- Certificates and signatures are still classical everywhere. That is informational here.
- A GREEN result is a statement about one connection setup, not a security certification.
- Different networks and CDNs can answer differently. Re-run from your own network before relying on a result.
