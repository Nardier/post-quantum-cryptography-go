# Post-Quantum Cryptography in Go

**Runnable, tested examples of post-quantum cryptography (PQC) in Go: ML-KEM (Kyber), ML-DSA (Dilithium), SLH-DSA (SPHINCS+), hybrid HPKE / X-Wing and post-quantum TLS, plus real-world use cases for finance, retail, healthcare, IoT, cloud, microservices, identity and government.**

**Languages:** English · [Português (Brasil)](README.pt-BR.md) · [Español](README.es.md)

[![CI](https://github.com/Nardier/post-quantum-cryptography-go/actions/workflows/ci.yml/badge.svg)](https://github.com/Nardier/post-quantum-cryptography-go/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/Nardier/post-quantum-cryptography-go.svg)](https://pkg.go.dev/github.com/Nardier/post-quantum-cryptography-go)
![Go 1.27+](https://img.shields.io/badge/go-1.27%2B-00ADD8?logo=go)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

Go 1.27 ships ML-KEM, ML-DSA, hybrid HPKE and post-quantum TLS in the standard library. This repository shows how to use them correctly, measures what they cost, and applies them to problems that real systems have. Every program runs with `go run`, and every security property it claims is checked by a test.

The full write-up (why migrate, how each algorithm works, pitfalls, migration roadmap) is in the **[guide](docs/en/GUIDE.md)**.

## Contents

- [Quick start](#quick-start)
- [Which algorithm should I use?](#which-algorithm-should-i-use)
- [Basic examples](#basic-examples)
- [Use cases by sector](#use-cases-by-sector)
- [Sizes and performance](#sizes-and-performance)
- [Post-quantum support in Go](#post-quantum-support-in-go)
- [Further reading](#further-reading)

## Quick start

Requirements: Go 1.27 or newer. With an older Go and `GOTOOLCHAIN=auto` (the default), the `go` command downloads the version declared in `go.mod`.

```bash
git clone https://github.com/Nardier/post-quantum-cryptography-go.git
cd post-quantum-cryptography-go
make run-all   # run every example and use case
make test      # run the tests
make bench     # classical vs post-quantum benchmarks
```

Or run a single program:

```bash
go run ./examples/06-tls-pq
```

The only third-party dependency is [Cloudflare CIRCL](https://github.com/cloudflare/circl), used for SLH-DSA and the raw X-Wing API, which are not in the standard library yet.

## Which algorithm should I use?

| You need to… | Use | Go API |
|---|---|---|
| Encrypt data to someone's public key (replace RSA-OAEP, ECIES) | HPKE with X-Wing | `hpke.MLKEM768X25519()` |
| Protect TLS against harvest-now-decrypt-later | Hybrid key exchange (on by default since Go 1.24) | `tls.X25519MLKEM768` |
| Sign messages, tokens, certificates | ML-DSA-65 | `crypto/mldsa` |
| Sign firmware or roots of trust that must last decades | SLH-DSA | CIRCL `sign/slhdsa` |
| Keep a classical safety net while migrating signatures | Ed25519 + ML-DSA dual signature | [example 07](examples/07-dual-signature) |
| Build your own protocol on a raw KEM | ML-KEM-768 | `crypto/mlkem` |

## Basic examples

| Folder | What it shows | Library |
|---|---|---|
| [01-mlkem](examples/01-mlkem) | Raw ML-KEM-768, KEM + AES-GCM, implicit rejection | `crypto/mlkem` |
| [02-hpke-hybrid](examples/02-hpke-hybrid) | Encrypting to a public key with HPKE and X-Wing | `crypto/hpke` |
| [03-mldsa](examples/03-mldsa) | ML-DSA-44/65/87 signatures, contexts, seeds | `crypto/mldsa` |
| [04-slhdsa](examples/04-slhdsa) | SLH-DSA signatures, small vs fast variants, pre-hash | CIRCL |
| [05-xwing-circl](examples/05-xwing-circl) | Raw X-Wing and interoperability with `crypto/hpke` | CIRCL |
| [06-tls-pq](examples/06-tls-pq) | TLS 1.3 with hybrid key exchange and an ML-DSA certificate | `crypto/tls`, `crypto/x509` |
| [07-dual-signature](examples/07-dual-signature) | Ed25519 + ML-DSA, valid only if both verify | `crypto/ed25519`, `crypto/mldsa` |
| [bench](bench) | Classical vs post-quantum, side by side | all |

## Use cases by sector

| Sector | Folder | Scenario |
|---|---|---|
| Banking, payments | [finance-payment-instructions](usecases/finance-payment-instructions) | A bank signs (ML-DSA-65) and encrypts (HPKE X-Wing) payment orders to a clearing house, which checks the participant registry, freshness and replays. |
| Retail | [retail-pos-offline-receipts](usecases/retail-pos-offline-receipts) | Offline point-of-sale terminals keep a hash-chained log of ML-DSA-44 signed receipts; the backend detects deleted, reordered or edited receipts. |
| Healthcare | [healthcare-records](usecases/healthcare-records) | Patient records encrypted once and shared with patient, physician and archive; referrals grant access without re-encryption. |
| IoT, automotive, medical devices | [iot-firmware-update](usecases/iot-firmware-update) | SLH-DSA signed firmware manifests verified with a 32-byte ROM key, with anti-rollback and digest checks. |
| Cloud, platform engineering | [cloud-kms-key-rotation](usecases/cloud-kms-key-rotation) | KMS-style envelope encryption rotating from a classical to a post-quantum key without re-encrypting data. |
| Microservices, service mesh | [microservices-mtls](usecases/microservices-mtls) | Internal ML-DSA PKI, SPIFFE-style identities and mTLS with per-caller authorization. |
| SaaS, identity | [api-tokens-jwt](usecases/api-tokens-jwt) | JWT access tokens signed with `ML-DSA-65` (RFC 9964), with strict verification. |
| Government, legal, notaries | [legal-long-term-signatures](usecases/legal-long-term-signatures) | Document signatures that stay valid after key expiry or revocation thanks to an SLH-DSA timestamp. |

## Sizes and performance

Measured by this repository on Apple Silicon (details in the [guide](docs/en/GUIDE.md#4-sizes-and-performance)).

| | Public key | Signature / ciphertext | Speed |
|---|---|---|---|
| X25519 | 32 B | 32 B | 43 µs keygen + agree |
| ML-KEM-768 | 1,184 B | 1,088 B | 20 µs encapsulate |
| X-Wing (ML-KEM-768 + X25519) | 1,216 B | 1,120 B | |
| Ed25519 | 32 B | 64 B | 11 µs sign |
| ML-DSA-65 | 1,952 B | 3,309 B | 280 µs sign, 71 µs verify |
| SLH-DSA-SHA2-128s | 32 B | 7,856 B | ~100 ms sign |

Key exchange is cheap; signatures are where size and CPU go up. An ML-DSA-65 JWT is 4.7 KB against 360 B for EdDSA.

## Post-quantum support in Go

| Version | Added |
|---|---|
| Go 1.24 (Feb 2025) | `crypto/mlkem`; TLS uses X25519MLKEM768 by default |
| Go 1.26 (Feb 2026) | `crypto/hpke` with ML-KEM and hybrid KEMs; SecP256r1MLKEM768 and SecP384r1MLKEM1024 in TLS |
| Go 1.27 (Aug 2026) | `crypto/mldsa`; ML-DSA in `crypto/x509` and `crypto/tls` |

## Further reading

- Standards: [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final), [RFC 9180 (HPKE)](https://www.rfc-editor.org/rfc/rfc9180), [RFC 9964 (ML-DSA in JOSE/COSE)](https://www.rfc-editor.org/rfc/rfc9964.html)
- Policy and timelines: [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/ipd), [UK NCSC migration timelines](https://www.ncsc.gov.uk/guidance/pqc-migration-timelines), [NSA CNSA 2.0](https://www.nsa.gov/Press-Room/News-Highlights/Article/Article/3148990/nsa-releases-future-quantum-resistant-qr-algorithm-requirements-for-national-se/)
- Go: [Go 1.27 release notes](https://go.dev/doc/go1.27), [Filippo Valsorda on ML-KEM in Go](https://words.filippo.io/mlkem768/), [Trail of Bits on side channels in PQ Go libraries](https://blog.trailofbits.com/2025/11/14/how-we-avoided-side-channels-in-our-new-post-quantum-go-cryptography-libraries/)
- Industry: [Cloudflare, State of the post-quantum Internet 2025](https://blog.cloudflare.com/pq-2025), [Signal SPQR](https://signal.org/blog/spqr/), [Apple iMessage PQ3](https://security.apple.com/blog/imessage-pq3/)
- Finance: [Europol Quantum Safe Financial Forum](https://europol.europa.eu/media-press/newsroom/news/call-for-action-urgent-plan-needed-to-transition-to-post-quantum-cryptography-together), [BIS Paper 158](https://www.bis.org/publ/bppdf/bispap158.pdf)
- Telecom: [GSMA PQ.03](https://www.gsma.com/newsroom/gsma_resources/pq-03-post-quantum-cryptography-guidelines-for-telecom-use-cases)
- Healthcare: [FDA premarket cybersecurity guidance](https://www.fda.gov/regulatory-information/search-fda-guidance-documents/cybersecurity-medical-devices-quality-system-considerations-and-content-premarket-submissions)

The [guide](docs/en/GUIDE.md#9-further-reading) has the complete list.

## Disclaimer

These are educational examples. The cryptographic primitives come from the Go standard library and CIRCL; the protocols built on top of them in `usecases/` (message formats, key registries, replay caches) are simplified and have not been audited. Review them before adapting them to production.

## License

[MIT](LICENSE)
