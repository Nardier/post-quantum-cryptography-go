# Post-quantum cryptography in Go: a practical guide

**Languages:** English · [Português (Brasil)](../pt-BR/GUIA.md) · [Español](../es/GUIA.md)

State as of December 2026, with Go 1.27.4 and Cloudflare CIRCL v1.6.5. Every size and timing in this guide comes from the examples and benchmarks in this repository, run on an Apple Silicon Mac.

## 1. Why now

A large enough quantum computer running Shor's algorithm breaks RSA, Diffie-Hellman and elliptic curves (ECDH, ECDSA, Ed25519). Nobody has that machine today, but two risks are already real:

- **Harvest now, decrypt later.** An attacker records encrypted traffic today and decrypts it once the computer exists. Any data that must stay secret for 10 years or more is already exposed if its key exchange is classical. This is why key exchange migrated first.
- **Long-lived signatures.** Firmware, roots of trust and signed documents created today must stay verifiable for decades. The short-term risk is lower, because forging a signature needs the quantum computer at attack time, but replacing a root of trust takes years.

Symmetric cryptography (AES, ChaCha20) and hashes (SHA-2, SHA-3) remain secure. Grover's algorithm halves their effective security, so AES-256 and SHA-256 keep a comfortable margin. Only asymmetric cryptography has to change.

Regulators have set dates. NIST's draft IR 8547 proposes deprecating RSA and elliptic curves in 2030 and disallowing them in 2035 for US federal use. The UK NCSC asks organizations to finish discovery and planning by 2028, migrate their highest-priority systems by 2031 and complete migration by 2035. NSA's CNSA 2.0 puts software and firmware signing and networking equipment first.

## 2. The standardized algorithms

NIST published the first three standards in August 2024.

| Standard | Name | Type | Math | Former name |
|---|---|---|---|---|
| FIPS 203 | ML-KEM | Key encapsulation (KEM) | Module lattices (Module-LWE) | CRYSTALS-Kyber |
| FIPS 204 | ML-DSA | Signature | Module lattices (Module-LWE/SIS) | CRYSTALS-Dilithium |
| FIPS 205 | SLH-DSA | Signature | Hash functions only | SPHINCS+ |

Two more are on the way. FN-DSA (Falcon) will become FIPS 206; its signatures are smaller than ML-DSA's, but constant-time implementation is much harder. HQC was selected in 2025 as a backup KEM based on error-correcting codes, in case an attack hits lattices.

### A KEM is not Diffie-Hellman

ML-KEM is not a Diffie-Hellman-style exchange where both sides contribute equally. It is a Key Encapsulation Mechanism with three operations:

1. The recipient generates a pair: an encapsulation key (public) and a decapsulation key (private).
2. The sender calls `Encapsulate` on the public key and gets a 32-byte shared secret plus a ciphertext.
3. The recipient calls `Decapsulate` on the ciphertext and recovers the same secret.

The secret is a key for symmetric cryptography. A KEM alone does not encrypt messages, which is what HPKE is for (section 5).

### Hybrids

Post-quantum algorithms are young and may still have design or implementation flaws. The industry practice is to combine a classical algorithm with a post-quantum one, so an attacker must break both. The most common hybrids:

- **X25519MLKEM768**: X25519 + ML-KEM-768. The default TLS 1.3 key exchange in Go, Chrome, Firefox and Cloudflare.
- **X-Wing**: also X25519 + ML-KEM-768, but designed as a general-purpose KEM with a 32-byte private key (draft-connolly-cfrg-xwing-kem). Go exposes it as `hpke.MLKEM768X25519()`.
- **SecP256r1MLKEM768 and SecP384r1MLKEM1024**: NIST-curve variants for FIPS-constrained environments.

## 3. What Go offers, version by version

| Version | Released | Post-quantum features |
|---|---|---|
| Go 1.24 | Feb 2025 | `crypto/mlkem` (ML-KEM-768 and 1024). TLS uses X25519MLKEM768 by default. |
| Go 1.26 | Feb 2026 | `crypto/hpke` (RFC 9180) with ML-KEM and hybrid KEMs. `crypto.Encapsulator` and `crypto.Decapsulator` interfaces. TLS adds SecP256r1MLKEM768 and SecP384r1MLKEM1024 to the defaults. `crypto/mlkem/mlkemtest` for known-answer tests. |
| Go 1.27 | Aug 2026 | `crypto/mldsa` (ML-DSA-44, 65 and 87). `crypto/x509` parses and issues ML-DSA certificates. `crypto/tls` accepts ML-DSA certificates (`MLDSA44/65/87` signature schemes). `tls.MLKEM1024` group (pure ML-KEM). `crypto.MLDSAMu` for external-μ signing. |

SLH-DSA, FN-DSA and X-Wing outside HPKE are not in the standard library yet. For those, use [CIRCL](https://github.com/cloudflare/circl), maintained by Cloudflare:

| CIRCL package | Algorithm |
|---|---|
| `sign/slhdsa` | SLH-DSA, all 12 FIPS 205 parameter sets |
| `sign/mldsa/mldsa44`, `mldsa65`, `mldsa87` | ML-DSA (for Go < 1.27) |
| `kem/mlkem/mlkem768`, `mlkem1024` | ML-KEM (for Go < 1.24) |
| `kem/xwing` | X-Wing raw API |

Trail of Bits also published pure-Go ML-DSA and SLH-DSA implementations with a focus on side-channel resistance (see Further reading).

**Rule of thumb:** use the standard library whenever it has the algorithm. It is audited, is part of Go's FIPS 140-3 module and gets fixes with every Go release. Reach for CIRCL only for what is missing.

## 4. Sizes and performance

The migration cost shows up mostly in size. Values measured by this repository:

| Algorithm | Public key | Stored private key | Ciphertext or signature |
|---|---|---|---|
| X25519 (classical) | 32 B | 32 B | 32 B |
| ML-KEM-768 | 1,184 B | 64 B (seed) | 1,088 B |
| ML-KEM-1024 | 1,568 B | 64 B (seed) | 1,568 B |
| X-Wing / MLKEM768X25519 | 1,216 B | 32 B | 1,120 B |
| Ed25519 (classical) | 32 B | 32 B | 64 B |
| ML-DSA-44 | 1,312 B | 32 B (seed) | 2,420 B |
| ML-DSA-65 | 1,952 B | 32 B (seed) | 3,309 B |
| ML-DSA-87 | 2,592 B | 32 B (seed) | 4,627 B |
| SLH-DSA-SHA2-128s | 32 B | 64 B | 7,856 B |
| SLH-DSA-SHA2-128f | 32 B | 64 B | 17,088 B |
| SLH-DSA-SHA2-256f | 64 B | 128 B | 49,856 B |

What that means in real artifacts:

| Artifact | Classical | Post-quantum (this repo) |
|---|---|---|
| Self-signed TLS certificate | a few hundred bytes (Ed25519) | 5,525 B (ML-DSA-65) |
| Workload certificate issued by an ML-DSA-87 CA | under 1 KB | 6,913 B |
| JWT access token | 360 B (EdDSA) | 4,695 B (ML-DSA-65) |
| Signed POS receipt | ~350 B | 2,709 B (ML-DSA-44) |

Speed, measured with `make bench` (Apple Silicon, one operation):

| Operation | Time |
|---|---|
| X25519: key generation + agreement | 43 µs |
| ML-KEM-768: key generation | 26 µs |
| ML-KEM-768: encapsulate | 20 µs |
| ML-KEM-768: decapsulate | 29 µs |
| Ed25519: sign / verify | 11 µs / 23 µs |
| ML-DSA-65: sign / verify | 280 µs / 71 µs |
| SLH-DSA-SHA2-128f: sign / verify | 4.8 ms / 0.3 ms |

ML-KEM is as fast as X25519, so key exchange costs no meaningful CPU. ML-DSA signs about 26 times slower than Ed25519, which matters for services that sign thousands of tokens per second. SLH-DSA is too slow to sign on a request path and fits rare, long-lived signatures.

## 5. Usage patterns

### 5.1 Encrypting to a public key: HPKE (example 02)

This is "encrypt a file for Bob", the replacement for RSA-OAEP or ECIES. Use `crypto/hpke` with a hybrid KEM:

```go
kem := hpke.MLKEM768X25519()
sk, _ := kem.GenerateKey()                         // recipient
pk, _ := kem.NewPublicKey(sk.PublicKey().Bytes())  // sender receives the bytes

info := []byte("my-app v1")
ct, _ := hpke.Seal(pk, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info, plaintext)
pt, _ := hpke.Open(sk, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info, ct)
```

HPKE solves what usually goes wrong when KEM + symmetric encryption are assembled by hand: key derivation, nonces, and binding the KEM ciphertext to the message ciphertext. The `info` field separates applications; changing it makes old messages unreadable, so treat it as part of your format. For several messages under one encapsulation, use `hpke.NewSender` and `hpke.NewRecipient`; messages must be opened in the order they were sealed.

### 5.2 Raw ML-KEM (example 01)

Use it when your protocol already defines key derivation, or to learn the mechanism. The example builds KEM + DEM (Data Encapsulation Mechanism) with HKDF and AES-256-GCM and shows two surprising details:

- `Decapsulate` with a tampered ciphertext **does not return an error**. Per FIPS 203 it returns a different pseudorandom secret ("implicit rejection"), so nothing leaks through timing or error messages. The authenticated symmetric layer is what detects tampering. Never use the KEM secret without an AEAD or MAC afterwards.
- The private key is stored as a **64-byte seed** (`dk.Bytes()`), not as the 2,400-byte expanded form.

### 5.3 Signing with ML-DSA (example 03)

```go
sk, _ := mldsa.GenerateKey(mldsa.MLDSA65())
opts := &mldsa.Options{Context: "my-app/orders"}
sig, _ := sk.Sign(rand.Reader, msg, opts)
err := mldsa.Verify(pk, msg, sig, opts)
```

Parameter choice: ML-DSA-65 is the sensible default (comparable to AES-192). ML-DSA-44 fits when size matters most, ML-DSA-87 when policy requires the top level.

`Context` (up to 255 bytes) is a domain label signed together with the message. A signature made with context "orders" fails with context "invoices". Use one context per purpose, unless a standard fixes it: JOSE/COSE (RFC 9964) and CMS (RFC 9882) require an empty context.

`*mldsa.PrivateKey` implements `crypto.Signer`, so it works anywhere that interface is accepted, including `x509.CreateCertificate` and `tls.Certificate`. The private key is a 32-byte seed. `Sign` is hedged (it mixes in internal randomness) and ignores the `io.Reader`; `SignDeterministic` exists for tests.

### 5.4 Signing with SLH-DSA (example 04)

For signatures that must last decades and whose security must not depend on lattices: firmware updates, PKI roots, timestamps. The `s` variants have smaller signatures and sign slowly; the `f` variants are fast and larger. SHA2 variants run faster than SHAKE on CPUs with SHA instructions. For large files, the example shows pre-hash mode (`NewPreHashWithHash`).

### 5.5 TLS (example 06)

If your service runs Go 1.24 or later with a default `tls.Config`, **key exchange is already hybrid post-quantum**, as client and as server. There is nothing to do except not overriding `CurvePreferences` with a classical-only list. Check with `conn.ConnectionState().CurveID`.

Watch out for:

- An old explicit `CurvePreferences`, such as `[]tls.CurveID{tls.X25519, tls.CurveP256}`, disables the hybrid. Search your code for it.
- `GODEBUG=tlsmlkem=0` and `tlssecpmlkem=0` disable it too. Since Go 1.27 an explicit `CurvePreferences` that lists a hybrid group wins over GODEBUG.
- A ClientHello with X25519MLKEM768 is over 1,200 bytes and spans more than one TCP packet. Old firewalls and load balancers sometimes break there. If handshakes time out after a Go upgrade, check the middlebox before the code.

For post-quantum **authentication**, Go 1.27 accepts ML-DSA certificates for servers and clients (mTLS). Example 06 runs TLS 1.3 with X25519MLKEM768 and an ML-DSA-65 certificate, with no classical component at all. Use ML-DSA certificates where you control both ends, such as service-to-service mTLS with your own CA. For public websites, the decision depends on what public CAs and browsers accept.

### 5.6 Dual signatures during the transition (example 07)

The example combines Ed25519 and ML-DSA-65 and only accepts when both verify. The format is educational. For X.509 and interoperable protocols, follow the IETF composite signatures work (draft-ietf-lamps-pq-composite-sigs).

### 5.7 X-Wing outside HPKE (example 05)

CIRCL's `kem/xwing` exposes the KEM without the HPKE layer. The example shows that keys generated with CIRCL seal and open messages in `crypto/hpke.MLKEM768X25519()`, useful for switching libraries without rotating keys.

## 6. Sector use cases

Each folder under `usecases/` is a runnable program with tests that encode its security properties.

| Sector | Example | Algorithms | What it demonstrates |
|---|---|---|---|
| Banking, payments | `finance-payment-instructions` | ML-DSA-65 + HPKE X-Wing | Sign-then-encrypt of payment orders, participant registry, replay and freshness checks, identity binding against surreptitious forwarding. |
| Retail | `retail-pos-offline-receipts` | ML-DSA-44 | Offline POS terminals producing a hash-chained, signed receipt log; the backend detects deleted, reordered and edited receipts. |
| Healthcare | `healthcare-records` | HPKE X-Wing + AES-256-GCM | Multi-recipient envelope encryption of patient records, granting access without re-encryption, revocation by key rotation. |
| IoT, automotive, medical devices | `iot-firmware-update` | SLH-DSA-SHA2-128s | Firmware manifest signing with a 32-byte ROM key, anti-rollback, model and digest checks. |
| Cloud, platform | `cloud-kms-key-rotation` | DHKEM(X25519) to X-Wing | KMS-style envelope encryption, rotation from a classical to a post-quantum KEK, rewrap without touching data, crypto-shredding. |
| Microservices | `microservices-mtls` | ML-DSA-87 CA, ML-DSA-65 leaves, X25519MLKEM768 | Internal PQ PKI, SPIFFE-style identities, mTLS with per-caller authorization. |
| SaaS, identity | `api-tokens-jwt` | ML-DSA-65 (RFC 9964) | JWT/JWS with `"alg":"ML-DSA-65"`, strict verification against alg confusion, size impact on HTTP headers. |
| Government, legal | `legal-long-term-signatures` | ML-DSA-65 + SLH-DSA timestamp | Long-term document signatures that stay valid after key expiry or later revocation, thanks to a hash-based timestamp. |

Sector notes:

- **Finance** has the longest confidentiality horizon in many jurisdictions (transaction records retained for years) and the strictest regulators. Europol's Quantum Safe Financial Forum, the BIS and FS-ISAC have all published calls to start migrating now.
- **Healthcare** data is sensitive for a lifetime, which makes it a top harvest-now target. The FDA's premarket cybersecurity guidance asks manufacturers to account for cryptography over the device's whole service life.
- **IoT and embedded** devices stay deployed for 10 to 20 years with keys burned into hardware, so firmware signing keys chosen today must survive the quantum transition. CNSA 2.0 puts firmware signing first for that reason.
- **Telecom** operators have the GSMA PQ.03 guidelines, which map PQC to protocols such as TLS and IPsec.

## 7. Migration roadmap

1. **Inventory.** List where asymmetric cryptography lives: TLS (inbound and outbound), mTLS, JWT/JWS, artifact signing, public-key encryption of data at rest, SSH, VPN, HSM and KMS. For each, note how long the data must stay secret or the signature valid.
2. **Key exchange first.** Upgrade to Go 1.24+ and remove classical-only `CurvePreferences`. For encrypting data to a public key, replace RSA-OAEP or ECIES with HPKE and `MLKEM768X25519`.
3. **Crypto agility.** Store the algorithm identifier with every key and ciphertext (HPKE KEM ID, certificate OID). Without it, the next migration, to HQC or FN-DSA, means reprocessing everything blind. The `cloud-kms-key-rotation` use case shows the pattern.
4. **Internal signatures.** Where you control both signer and verifier (service tokens, build artifact signing), adopt ML-DSA-65 or a dual signature.
5. **PKI.** Plan your internal CA with ML-DSA or SLH-DSA at the root. An SLH-DSA root has a large signature but is verified rarely.
6. **Measure.** Handshake size, p99 latency, token size. ML-DSA JWTs exceed 4 KB and can break HTTP header limits.

## 8. Common pitfalls

- **Using the KEM secret without authentication.** Because of implicit rejection, a tampered ciphertext yields a valid-looking wrong secret. Always derive with HKDF and use an AEAD, or use HPKE.
- **Storing the expanded key.** Store the seed (`Bytes()`). It is smaller, it is the format recommended by FIPS 203/204, and it avoids incompatibilities between libraries.
- **Mixing up parameter sets on decode.** `mldsa.NewPublicKey` takes the parameter set explicitly. Store it with the key.
- **Empty context everywhere.** One context per purpose prevents reusing signatures across domains, except where a standard mandates an empty one.
- **Rolling your own implementation.** Lattices need constant-time arithmetic, correct sampling and careful rejection handling. Use an audited library.
- **Old toolchains.** The module declares `go 1.27`. If your editor's `gopls` runs Go 1.26 it reports `could not import crypto/mldsa`. Install Go 1.27 or let `GOTOOLCHAIN=auto` download the version in `go.mod`.
- **FIPS 140-3.** With the v1.0.0 Go Cryptographic Module, `crypto/mldsa` returns errors. You need module v1.26.0 or later.

## 9. Further reading

Standards and policy

- [FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 205 (SLH-DSA)](https://csrc.nist.gov/pubs/fips/205/final)
- [NIST IR 8547: Transition to post-quantum cryptography standards](https://csrc.nist.gov/pubs/ir/8547/ipd)
- [UK NCSC: Timelines for migration to post-quantum cryptography](https://www.ncsc.gov.uk/guidance/pqc-migration-timelines)
- [NSA: CNSA 2.0 quantum-resistant algorithm requirements](https://www.nsa.gov/Press-Room/News-Highlights/Article/Article/3148990/nsa-releases-future-quantum-resistant-qr-algorithm-requirements-for-national-se/)
- [RFC 9180: HPKE](https://www.rfc-editor.org/rfc/rfc9180), [RFC 9881: ML-DSA in X.509](https://www.rfc-editor.org/rfc/rfc9881), [RFC 9882: ML-DSA in CMS](https://www.rfc-editor.org/rfc/rfc9882.html), [RFC 9964: ML-DSA for JOSE and COSE](https://www.rfc-editor.org/rfc/rfc9964.html)
- [X-Wing KEM draft](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/), [Composite ML-DSA draft](https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-sigs/)

Go

- [Go 1.27 release notes](https://go.dev/doc/go1.27), [Go 1.26](https://go.dev/doc/go1.26), [Go 1.24](https://go.dev/doc/go1.24)
- Package docs: [crypto/mlkem](https://pkg.go.dev/crypto/mlkem), [crypto/mldsa](https://pkg.go.dev/crypto/mldsa), [crypto/hpke](https://pkg.go.dev/crypto/hpke)
- Filippo Valsorda: [ML-KEM-768 in Go](https://words.filippo.io/mlkem768/), [Use seeds as ML-KEM keys](https://words.filippo.io/ml-kem-seeds/), [Enough polynomials to implement Kyber](https://words.filippo.io/kyber-math/), [Quantum computer timelines](https://words.filippo.io/crqc-timeline)
- Trail of Bits: [Avoiding side channels in post-quantum Go libraries](https://blog.trailofbits.com/2025/11/14/how-we-avoided-side-channels-in-our-new-post-quantum-go-cryptography-libraries/)
- [Cloudflare CIRCL](https://github.com/cloudflare/circl)

Internet and messaging

- Cloudflare: [State of the post-quantum Internet in 2025](https://blog.cloudflare.com/pq-2025), [Post-quantum roadmap](https://blog.cloudflare.com/post-quantum-roadmap), [ML-DSA will have to do](https://blog.cloudflare.com/ml-dsa-will-have-to-do/)
- Chromium: [Protecting Chrome traffic with hybrid Kyber KEM](https://blog.chromium.org/2023/08/protecting-chrome-traffic-with-hybrid.html)
- Signal: [Signal Protocol and post-quantum ratchets (SPQR)](https://signal.org/blog/spqr/)
- Apple: [iMessage with PQ3](https://security.apple.com/blog/imessage-pq3/)
- [Open Quantum Safe](https://openquantumsafe.org/)

By sector

- Finance: [Europol Quantum Safe Financial Forum call to action](https://europol.europa.eu/media-press/newsroom/news/call-for-action-urgent-plan-needed-to-transition-to-post-quantum-cryptography-together), [BIS Paper 158: Quantum-readiness for the financial system](https://www.bis.org/publ/bppdf/bispap158.pdf), [FS-ISAC on a global PQC timeline](https://www.fsisac.com/newsroom/fs-isac-urges-global-coordination-for-migration-to-post-quantum-cryptography-in-financial-services)
- Telecom: [GSMA PQ.03 Post-Quantum Cryptography Guidelines for Telecom Use Cases](https://www.gsma.com/newsroom/gsma_resources/pq-03-post-quantum-cryptography-guidelines-for-telecom-use-cases)
- Healthcare and medical devices: [FDA premarket cybersecurity guidance](https://www.fda.gov/regulatory-information/search-fda-guidance-documents/cybersecurity-medical-devices-quality-system-considerations-and-content-premarket-submissions)
