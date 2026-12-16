# Sample contract clause templates for post-quantum readiness (starter, v0.1)

These are drafting aids, not legal advice. Adapt them with a qualified lawyer to your jurisdiction and contract.
Square brackets are for you to fill in. Standards and dates change: check the current versions before use.

## Clause 1. Post-quantum migration roadmap
The Supplier shall, within [60] days of the Effective Date, provide the Customer with a written roadmap for migrating all systems that process Customer Data to cryptographic algorithms that are considered secure against attacks by quantum computers, in line with [NIST FIPS 203, 204 and 205 and the EU coordinated implementation roadmap for the transition to post-quantum cryptography, as in force]. The roadmap shall name an accountable owner and give dated milestones. The Supplier shall update the roadmap at least once a year and shall notify the Customer in writing of any material delay.

## Clause 2. Hybrid key exchange for data in transit
From [DATE], the Supplier shall protect Customer Data in transit over public networks using TLS 1.3 or a successor protocol with a hybrid key exchange that combines a classical algorithm and a post-quantum algorithm (for example X25519MLKEM768), where the Customer's systems support it. Until then, the Supplier shall use TLS 1.3 or TLS 1.2 with forward secrecy, and shall tell the Customer which endpoints do not yet offer a hybrid key exchange.

## Clause 3. Cryptographic inventory
The Supplier shall provide, within [30] days of a written request and at least once a year, a cryptographic inventory (cryptographic bill of materials, for example in CycloneDX format) covering the systems and products that process Customer Data or are delivered to the Customer. The inventory shall list algorithms, key lengths, protocols, certificate authorities and where keys are held.

## Clause 4. Crypto-agility and replacement of algorithms
The Supplier shall design and operate the services and products covered by this Agreement so that cryptographic algorithms and key sizes can be replaced without replacing the product. If a competent authority, a standards body or the Customer's reasonable security assessment finds an algorithm in use to be no longer adequate, the Supplier shall present a replacement plan within [30] days and complete the replacement within [DATE / number] months, at no additional charge for [defined scope].

## Clause 5. Long-lived devices, firmware and audit
For hardware and firmware delivered to the Customer with an expected life beyond [2030], the Supplier shall (a) provide security updates, including updates to new cryptographic algorithms, for at least [number] years after delivery, (b) disclose in writing whether firmware and software signing can be moved to post-quantum signatures and by when, and (c) permit the Customer, on [30] days' notice and no more than once a year, to review evidence supporting the Supplier's statements under Clauses 1 to 4. The Supplier warrants that written statements given in its questionnaire answers are accurate when given and shall correct them promptly if they become inaccurate.
