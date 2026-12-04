# Criptografía poscuántica en Go

**Ejemplos ejecutables y probados de criptografía poscuántica (PQC) en Go: ML-KEM (Kyber), ML-DSA (Dilithium), SLH-DSA (SPHINCS+), HPKE híbrido / X-Wing y TLS poscuántico, con casos de uso reales para finanzas, comercio minorista, salud, IoT, nube, microservicios, identidad y gobierno.**

**Idiomas:** [English](README.md) · [Português (Brasil)](README.pt-BR.md) · Español

[![CI](https://github.com/Nardier/post-quantum-cryptography-go/actions/workflows/ci.yml/badge.svg)](https://github.com/Nardier/post-quantum-cryptography-go/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/Nardier/post-quantum-cryptography-go.svg)](https://pkg.go.dev/github.com/Nardier/post-quantum-cryptography-go)
![Go 1.27+](https://img.shields.io/badge/go-1.27%2B-00ADD8?logo=go)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

Go 1.27 incluye ML-KEM, ML-DSA, HPKE híbrido y TLS poscuántico en la biblioteca estándar. Este repositorio muestra cómo usarlos correctamente, mide cuánto cuestan y los aplica a problemas de sistemas reales. Cada programa se ejecuta con `go run`, y cada propiedad de seguridad que afirma está comprobada por una prueba.

El texto completo (por qué migrar, cómo funciona cada algoritmo, errores comunes, hoja de ruta de migración) está en la **[guía](docs/es/GUIA.md)**.

## Contenido

- [Inicio rápido](#inicio-rápido)
- [¿Qué algoritmo usar?](#qué-algoritmo-usar)
- [Ejemplos básicos](#ejemplos-básicos)
- [Casos de uso por sector](#casos-de-uso-por-sector)
- [Tamaños y rendimiento](#tamaños-y-rendimiento)
- [Soporte poscuántico en Go](#soporte-poscuántico-en-go)
- [Lecturas recomendadas](#lecturas-recomendadas)

## Inicio rápido

Requisito: Go 1.27 o posterior. Con un Go más antiguo y `GOTOOLCHAIN=auto` (el valor por defecto), el comando `go` descarga la versión declarada en `go.mod`.

```bash
git clone https://github.com/Nardier/post-quantum-cryptography-go.git
cd post-quantum-cryptography-go
make run-all   # ejecuta todos los ejemplos y casos de uso
make test      # ejecuta las pruebas
make bench     # benchmarks clásico frente a poscuántico
```

O ejecuta un solo programa:

```bash
go run ./examples/06-tls-pq
```

La única dependencia externa es [Cloudflare CIRCL](https://github.com/cloudflare/circl), usada para SLH-DSA y para la API directa de X-Wing, que todavía no están en la biblioteca estándar.

Los comentarios del código están en inglés, para que sirvan a cualquier lector.

## ¿Qué algoritmo usar?

| Necesitas… | Usa | API en Go |
|---|---|---|
| Cifrar datos para la clave pública de alguien (sustituir RSA-OAEP, ECIES) | HPKE con X-Wing | `hpke.MLKEM768X25519()` |
| Proteger TLS frente a "almacenar ahora, descifrar después" | Intercambio de claves híbrido (por defecto desde Go 1.24) | `tls.X25519MLKEM768` |
| Firmar mensajes, tokens, certificados | ML-DSA-65 | `crypto/mldsa` |
| Firmar firmware o raíces de confianza que deben durar décadas | SLH-DSA | CIRCL `sign/slhdsa` |
| Conservar una red de seguridad clásica durante la migración | Firma doble Ed25519 + ML-DSA | [ejemplo 07](examples/07-dual-signature) |
| Construir tu propio protocolo sobre un KEM directo | ML-KEM-768 | `crypto/mlkem` |

## Ejemplos básicos

| Carpeta | Qué muestra | Biblioteca |
|---|---|---|
| [01-mlkem](examples/01-mlkem) | ML-KEM-768 directo, KEM + AES-GCM, rechazo implícito | `crypto/mlkem` |
| [02-hpke-hybrid](examples/02-hpke-hybrid) | Cifrar para una clave pública con HPKE y X-Wing | `crypto/hpke` |
| [03-mldsa](examples/03-mldsa) | Firmas ML-DSA-44/65/87, contexto, semillas | `crypto/mldsa` |
| [04-slhdsa](examples/04-slhdsa) | Firmas SLH-DSA, variantes compactas y rápidas, prehash | CIRCL |
| [05-xwing-circl](examples/05-xwing-circl) | X-Wing directo e interoperabilidad con `crypto/hpke` | CIRCL |
| [06-tls-pq](examples/06-tls-pq) | TLS 1.3 con intercambio híbrido y certificado ML-DSA | `crypto/tls`, `crypto/x509` |
| [07-dual-signature](examples/07-dual-signature) | Ed25519 + ML-DSA, válida solo si ambas verifican | `crypto/ed25519`, `crypto/mldsa` |
| [bench](bench) | Clásico y poscuántico lado a lado | todas |

## Casos de uso por sector

| Sector | Carpeta | Escenario |
|---|---|---|
| Banca, pagos | [finance-payment-instructions](usecases/finance-payment-instructions) | Un banco firma (ML-DSA-65) y cifra (HPKE X-Wing) órdenes de pago para la cámara de compensación, que verifica el registro de participantes, la vigencia y las repeticiones. |
| Comercio minorista | [retail-pos-offline-receipts](usecases/retail-pos-offline-receipts) | Terminales de punto de venta sin conexión mantienen un registro encadenado por hash de tickets firmados con ML-DSA-44; el servidor detecta tickets borrados, reordenados o editados. |
| Salud | [healthcare-records](usecases/healthcare-records) | Historias clínicas cifradas una vez y compartidas con paciente, médico y archivo del hospital; las derivaciones dan acceso sin volver a cifrar. |
| IoT, automoción, dispositivos médicos | [iot-firmware-update](usecases/iot-firmware-update) | Manifiestos de firmware firmados con SLH-DSA, verificados con una clave de 32 bytes grabada en ROM, con protección contra downgrade y comprobación de hash. |
| Nube, ingeniería de plataforma | [cloud-kms-key-rotation](usecases/cloud-kms-key-rotation) | Cifrado de sobre al estilo KMS, rotando de una clave clásica a una poscuántica sin volver a cifrar los datos. |
| Microservicios, service mesh | [microservices-mtls](usecases/microservices-mtls) | PKI interna ML-DSA, identidades al estilo SPIFFE y mTLS con autorización por servicio llamante. |
| SaaS, identidad | [api-tokens-jwt](usecases/api-tokens-jwt) | Tokens JWT firmados con `ML-DSA-65` (RFC 9964) y verificación estricta. |
| Gobierno, legal, notarías | [legal-long-term-signatures](usecases/legal-long-term-signatures) | Firmas de documentos que siguen siendo válidas después de que la clave expire o se revoque, gracias a un sello de tiempo SLH-DSA. |

## Tamaños y rendimiento

Medidos por este repositorio en Apple Silicon (detalles en la [guía](docs/es/GUIA.md#4-tamaños-y-rendimiento)).

| | Clave pública | Firma / texto cifrado | Velocidad |
|---|---|---|---|
| X25519 | 32 B | 32 B | 43 µs generar + acuerdo |
| ML-KEM-768 | 1.184 B | 1.088 B | 20 µs encapsular |
| X-Wing (ML-KEM-768 + X25519) | 1.216 B | 1.120 B | |
| Ed25519 | 32 B | 64 B | 11 µs firmar |
| ML-DSA-65 | 1.952 B | 3.309 B | 280 µs firmar, 71 µs verificar |
| SLH-DSA-SHA2-128s | 32 B | 7.856 B | ~100 ms firmar |

El intercambio de claves es barato; las firmas son donde suben el tamaño y la CPU. Un JWT con ML-DSA-65 ocupa 4,7 KB, frente a 360 B con EdDSA.

## Soporte poscuántico en Go

| Versión | Novedad |
|---|---|
| Go 1.24 (feb. 2025) | `crypto/mlkem`; TLS usa X25519MLKEM768 por defecto |
| Go 1.26 (feb. 2026) | `crypto/hpke` con ML-KEM y KEM híbridos; SecP256r1MLKEM768 y SecP384r1MLKEM1024 en TLS |
| Go 1.27 (ago. 2026) | `crypto/mldsa`; ML-DSA en `crypto/x509` y `crypto/tls` |

## Lecturas recomendadas

- Estándares: [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final), [RFC 9180 (HPKE)](https://www.rfc-editor.org/rfc/rfc9180), [RFC 9964 (ML-DSA en JOSE/COSE)](https://www.rfc-editor.org/rfc/rfc9964.html)
- Políticas y plazos: [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/ipd), [plazos de migración del NCSC (Reino Unido)](https://www.ncsc.gov.uk/guidance/pqc-migration-timelines), [NSA CNSA 2.0](https://www.nsa.gov/Press-Room/News-Highlights/Article/Article/3148990/nsa-releases-future-quantum-resistant-qr-algorithm-requirements-for-national-se/)
- Go: [notas de Go 1.27](https://go.dev/doc/go1.27), [Filippo Valsorda sobre ML-KEM en Go](https://words.filippo.io/mlkem768/), [Trail of Bits sobre canales laterales en bibliotecas PQ en Go](https://blog.trailofbits.com/2025/11/14/how-we-avoided-side-channels-in-our-new-post-quantum-go-cryptography-libraries/)
- Industria: [Cloudflare, estado de Internet poscuántica en 2025](https://blog.cloudflare.com/pq-2025), [Signal SPQR](https://signal.org/blog/spqr/), [Apple iMessage PQ3](https://security.apple.com/blog/imessage-pq3/)
- Finanzas: [Europol Quantum Safe Financial Forum](https://europol.europa.eu/media-press/newsroom/news/call-for-action-urgent-plan-needed-to-transition-to-post-quantum-cryptography-together), [BIS Paper 158](https://www.bis.org/publ/bppdf/bispap158.pdf)
- Telecomunicaciones: [GSMA PQ.03](https://www.gsma.com/newsroom/gsma_resources/pq-03-post-quantum-cryptography-guidelines-for-telecom-use-cases)
- Salud: [guía de ciberseguridad precomercialización de la FDA](https://www.fda.gov/regulatory-information/search-fda-guidance-documents/cybersecurity-medical-devices-quality-system-considerations-and-content-premarket-submissions)

La [guía](docs/es/GUIA.md#9-lecturas-recomendadas) tiene la lista completa.

## Aviso

Estos son ejemplos didácticos. Las primitivas criptográficas vienen de la biblioteca estándar de Go y de CIRCL; los protocolos construidos sobre ellas en `usecases/` (formatos de mensaje, registros de claves, cachés contra repetición) están simplificados y no han sido auditados. Revísalos antes de adaptarlos a producción.

## Licencia

[MIT](LICENSE)
