import unittest

from pq_readiness_check.handshake import parse_probe, parse_cert
from pq_readiness_check.rules import rate, GREEN, AMBER, RED, GREY

TLS13_HYBRID = """Certificate chain
 0 s:CN=example.org
   i:C=US, O=Test CA, CN=Test
   a:PKEY: EC, (prime256v1); sigalg: ecdsa-with-SHA256
   v:NotBefore: Nov  3 22:47:56 2026 GMT; NotAfter: Feb  1 23:47:08 2030 GMT
-----BEGIN CERTIFICATE-----
---
Peer signature type: ecdsa_secp256r1_sha256
Negotiated TLS1.3 group: X25519MLKEM768
---
Verification: OK
---
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Protocol: TLSv1.3
"""

TLS13_CLASSIC = TLS13_HYBRID.replace("Negotiated TLS1.3 group: X25519MLKEM768", "Peer Temp Key: X25519, 253 bits")

TLS12 = """Certificate chain
 0 s:CN=old.example
   i:CN=Test
   a:PKEY: RSA, 2048 (bit); sigalg: sha256WithRSAEncryption
   v:NotBefore: Nov  3 22:47:56 2026 GMT; NotAfter: Feb  1 23:47:08 2030 GMT
---
Server Temp Key: ECDH, prime256v1, 256 bits
---
New, TLSv1.2, Cipher is ECDHE-RSA-AES256-GCM-SHA384
Protocol: TLSv1.2
"""

FAIL = "CONNECTED(00000003)\n40E7:error:0A000410:SSL routines:ssl3_read_bytes:ssl/tls alert handshake failure\nNew, (NONE), Cipher is (NONE)\n"


def host(text, hybrid_accepted, hybrid_group=None):
    p = parse_probe("default", text)
    return {"probes": [p.__dict__], "cert": (parse_cert(text).__dict__ if parse_cert(text) else None),
            "hybrid_accepted": hybrid_accepted, "hybrid_group": hybrid_group}


class RulesTest(unittest.TestCase):
    def test_parse_hybrid(self):
        p = parse_probe("default", TLS13_HYBRID)
        self.assertTrue(p.ok)
        self.assertEqual(p.protocol, "TLSv1.3")
        self.assertEqual(p.group, "X25519MLKEM768")

    def test_parse_cert(self):
        c = parse_cert(TLS13_HYBRID)
        self.assertEqual(c.key_family, "EC")
        self.assertEqual(c.sig_alg, "ecdsa-with-SHA256")

    def test_green(self):
        r = rate(host(TLS13_HYBRID, True, "X25519MLKEM768"))
        self.assertEqual(r.level, GREEN)
        self.assertIn("R5", r.rules)

    def test_amber_tls13(self):
        r = rate(host(TLS13_CLASSIC, False))
        self.assertEqual(r.level, AMBER)
        self.assertIn("R6", r.rules)

    def test_amber_tls12(self):
        r = rate(host(TLS12, False))
        self.assertEqual(r.level, AMBER)
        self.assertIn("R7", r.rules)

    def test_grey_on_failure(self):
        r = rate(host(FAIL, None))
        self.assertEqual(r.level, GREY)
        self.assertIn("R1", r.rules)

    def test_grey_when_local_openssl_cannot_test(self):
        r = rate(host(TLS13_CLASSIC, None))
        self.assertEqual(r.level, GREY)
        self.assertIn("R2", r.rules)

    def test_red_weak_cert(self):
        weak = TLS13_CLASSIC.replace("EC, (prime256v1); sigalg: ecdsa-with-SHA256", "RSA, 1024 (bit); sigalg: sha1WithRSAEncryption")
        r = rate(host(weak, False))
        self.assertEqual(r.level, RED)
        self.assertIn("R4", r.rules)

    def test_deterministic(self):
        h = host(TLS13_CLASSIC, False)
        self.assertEqual(rate(h).to_dict(), rate(h).to_dict())


if __name__ == "__main__":
    unittest.main()
