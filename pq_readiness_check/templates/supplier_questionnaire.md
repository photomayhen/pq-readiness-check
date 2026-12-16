# Supplier post-quantum readiness questionnaire (starter template, v0.1)

Use this with the output of pq-readiness-check. The scan shows only the public TLS side of one domain.
This questionnaire asks for the rest. Send it only to suppliers you have a business relationship with.
Ask for evidence (a document, a configuration extract, a dated roadmap), not only Yes or No.

Supplier: ____________________  Contact: ____________________  Date: ____________

## A. What data and how long
1. Which of our data do you store or process (personal data, contracts, designs, credentials, other)?
2. For each type, how many years must it stay confidential (your estimate and ours)?
3. Does any of it travel over the public internet, over a VPN, or by email? Which?

## B. Where cryptography is used
4. Which systems protect our data in transit (web, API, VPN, email, file transfer)? Which TLS versions and key exchange groups do they allow?
5. Which systems protect our data at rest (databases, backups, laptops, mobile devices)? Which algorithms and key lengths?
6. Which public-key algorithms do you use for signatures, certificates and code or firmware signing (RSA, ECDSA, EdDSA, other)?
7. Where are your keys kept (cloud key service, hardware security module, files)? Who can access them?

## C. Inventory
8. Do you keep a cryptographic inventory (a cryptographic bill of materials, CBOM, for example in CycloneDX format)? Can you share it for the systems that handle our data?
9. Do you keep a software bill of materials (SBOM) for the products you deliver to us?

## D. Post-quantum plan
10. Do you have a written post-quantum migration plan? Who owns it? Please share the dated milestones.
11. Which of your systems already offer a hybrid post-quantum key exchange (for example X25519MLKEM768 in TLS 1.3)? Which do not yet, and by when?
12. Which standards and guidance do you follow (NIST FIPS 203, 204 and 205; NIST IR 8547; the EU coordinated roadmap for post-quantum cryptography; other)?
13. Can you change cryptographic algorithms without replacing the product (crypto-agility)? How long would a change take?

## E. Devices and long-lived products
14. For any hardware or firmware you deliver: can it be updated to new algorithms after delivery? For how many years will you provide updates?
15. Is firmware and software signing planned to move to post-quantum signatures? When?

## F. Third parties and evidence
16. Which sub-suppliers handle our data, and do you ask them these same questions?
17. Do you agree to tell us in writing about material changes to the answers above, and to answer this questionnaire again once a year?

## Reading the answers
- No plan, no dates, no inventory: treat as AMBER at best, whatever the scan says.
- A plan with dates, an inventory and evidence of hybrid key exchange: consistent with a GREEN scan.
- A claim that contradicts the scan (for example "all systems hybrid" and a classical-only handshake): ask for an explanation in writing.
