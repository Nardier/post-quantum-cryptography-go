# Criptografia pós-quântica em Go

**Exemplos executáveis e testados de criptografia pós-quântica (PQC) em Go: ML-KEM (Kyber), ML-DSA (Dilithium), SLH-DSA (SPHINCS+), HPKE híbrido / X-Wing e TLS pós-quântico, com casos de uso reais para finanças, varejo, saúde, IoT, nuvem, microsserviços, identidade e governo.**

**Idiomas:** [English](README.md) · Português (Brasil) · [Español](README.es.md)

[![CI](https://github.com/Nardier/post-quantum-cryptography-go/actions/workflows/ci.yml/badge.svg)](https://github.com/Nardier/post-quantum-cryptography-go/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/Nardier/post-quantum-cryptography-go.svg)](https://pkg.go.dev/github.com/Nardier/post-quantum-cryptography-go)
![Go 1.27+](https://img.shields.io/badge/go-1.27%2B-00ADD8?logo=go)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

O Go 1.27 traz ML-KEM, ML-DSA, HPKE híbrido e TLS pós-quântico na biblioteca padrão. Este repositório mostra como usá-los corretamente, mede quanto custam e os aplica a problemas de sistemas reais. Todo programa roda com `go run`, e toda propriedade de segurança que ele afirma é verificada por um teste.

O texto completo (por que migrar, como cada algoritmo funciona, armadilhas, roteiro de migração) está no **[guia](docs/pt-BR/GUIA.md)**.

## Conteúdo

- [Início rápido](#início-rápido)
- [Qual algoritmo usar?](#qual-algoritmo-usar)
- [Exemplos básicos](#exemplos-básicos)
- [Casos de uso por setor](#casos-de-uso-por-setor)
- [Tamanhos e desempenho](#tamanhos-e-desempenho)
- [Suporte pós-quântico no Go](#suporte-pós-quântico-no-go)
- [Leitura recomendada](#leitura-recomendada)

## Início rápido

Requisito: Go 1.27 ou mais novo. Com Go mais antigo e `GOTOOLCHAIN=auto` (o padrão), o comando `go` baixa a versão declarada no `go.mod`.

```bash
git clone https://github.com/Nardier/post-quantum-cryptography-go.git
cd post-quantum-cryptography-go
make run-all   # executa todos os exemplos e casos de uso
make test      # roda os testes
make bench     # benchmarks clássico x pós-quântico
```

Ou rode um programa só:

```bash
go run ./examples/06-tls-pq
```

A única dependência externa é a [Cloudflare CIRCL](https://github.com/cloudflare/circl), usada para SLH-DSA e para a API crua do X-Wing, que ainda não estão na biblioteca padrão.

Os comentários do código estão em inglês, para servir a qualquer leitor.

## Qual algoritmo usar?

| Você precisa… | Use | API em Go |
|---|---|---|
| Cifrar dados para a chave pública de alguém (substituir RSA-OAEP, ECIES) | HPKE com X-Wing | `hpke.MLKEM768X25519()` |
| Proteger TLS contra "colher agora, decifrar depois" | Troca de chaves híbrida (padrão desde o Go 1.24) | `tls.X25519MLKEM768` |
| Assinar mensagens, tokens, certificados | ML-DSA-65 | `crypto/mldsa` |
| Assinar firmware ou raízes de confiança que duram décadas | SLH-DSA | CIRCL `sign/slhdsa` |
| Manter uma rede de segurança clássica durante a migração | Assinatura dupla Ed25519 + ML-DSA | [exemplo 07](examples/07-dual-signature) |
| Montar seu próprio protocolo sobre um KEM cru | ML-KEM-768 | `crypto/mlkem` |

## Exemplos básicos

| Pasta | O que mostra | Biblioteca |
|---|---|---|
| [01-mlkem](examples/01-mlkem) | ML-KEM-768 cru, KEM + AES-GCM, rejeição implícita | `crypto/mlkem` |
| [02-hpke-hybrid](examples/02-hpke-hybrid) | Cifrar para chave pública com HPKE e X-Wing | `crypto/hpke` |
| [03-mldsa](examples/03-mldsa) | Assinaturas ML-DSA-44/65/87, contexto, sementes | `crypto/mldsa` |
| [04-slhdsa](examples/04-slhdsa) | Assinaturas SLH-DSA, variantes compactas e rápidas, pré-hash | CIRCL |
| [05-xwing-circl](examples/05-xwing-circl) | X-Wing cru e interoperabilidade com `crypto/hpke` | CIRCL |
| [06-tls-pq](examples/06-tls-pq) | TLS 1.3 com troca de chaves híbrida e certificado ML-DSA | `crypto/tls`, `crypto/x509` |
| [07-dual-signature](examples/07-dual-signature) | Ed25519 + ML-DSA, válida só se as duas conferirem | `crypto/ed25519`, `crypto/mldsa` |
| [bench](bench) | Clássico e pós-quântico lado a lado | todas |

## Casos de uso por setor

| Setor | Pasta | Cenário |
|---|---|---|
| Bancos, pagamentos | [finance-payment-instructions](usecases/finance-payment-instructions) | Um banco assina (ML-DSA-65) e cifra (HPKE X-Wing) ordens de pagamento para a câmara de compensação, que confere o cadastro de participantes, a validade no tempo e repetições. |
| Varejo | [retail-pos-offline-receipts](usecases/retail-pos-offline-receipts) | Terminais de PDV offline mantêm um registro encadeado por hash de cupons assinados com ML-DSA-44; o servidor detecta cupons apagados, reordenados ou editados. |
| Saúde | [healthcare-records](usecases/healthcare-records) | Prontuários cifrados uma vez e compartilhados com paciente, médico e arquivo do hospital; encaminhamentos dão acesso sem recifrar. |
| IoT, automotivo, dispositivos médicos | [iot-firmware-update](usecases/iot-firmware-update) | Manifestos de firmware assinados com SLH-DSA, verificados com chave de 32 bytes gravada em ROM, com proteção contra downgrade e checagem de hash. |
| Nuvem, engenharia de plataforma | [cloud-kms-key-rotation](usecases/cloud-kms-key-rotation) | Cifragem em envelope estilo KMS, com rotação de chave clássica para pós-quântica sem recifrar os dados. |
| Microsserviços, service mesh | [microservices-mtls](usecases/microservices-mtls) | PKI interna ML-DSA, identidades no formato SPIFFE e mTLS com autorização por serviço chamador. |
| SaaS, identidade | [api-tokens-jwt](usecases/api-tokens-jwt) | Tokens JWT assinados com `ML-DSA-65` (RFC 9964) e verificação estrita. |
| Governo, jurídico, cartórios | [legal-long-term-signatures](usecases/legal-long-term-signatures) | Assinaturas de documentos que continuam válidas depois de a chave expirar ou ser revogada, graças a um carimbo de tempo SLH-DSA. |

## Tamanhos e desempenho

Medidos por este repositório em Apple Silicon (detalhes no [guia](docs/pt-BR/GUIA.md#4-tamanhos-e-desempenho)).

| | Chave pública | Assinatura / ciphertext | Velocidade |
|---|---|---|---|
| X25519 | 32 B | 32 B | 43 µs gerar + acordo |
| ML-KEM-768 | 1.184 B | 1.088 B | 20 µs encapsular |
| X-Wing (ML-KEM-768 + X25519) | 1.216 B | 1.120 B | |
| Ed25519 | 32 B | 64 B | 11 µs assinar |
| ML-DSA-65 | 1.952 B | 3.309 B | 280 µs assinar, 71 µs verificar |
| SLH-DSA-SHA2-128s | 32 B | 7.856 B | ~100 ms assinar |

A troca de chaves é barata; as assinaturas são onde tamanho e CPU sobem. Um JWT com ML-DSA-65 tem 4,7 KB, contra 360 B com EdDSA.

## Suporte pós-quântico no Go

| Versão | Novidade |
|---|---|
| Go 1.24 (fev/2025) | `crypto/mlkem`; TLS usa X25519MLKEM768 por padrão |
| Go 1.26 (fev/2026) | `crypto/hpke` com ML-KEM e KEMs híbridos; SecP256r1MLKEM768 e SecP384r1MLKEM1024 no TLS |
| Go 1.27 (ago/2026) | `crypto/mldsa`; ML-DSA em `crypto/x509` e `crypto/tls` |

## Leitura recomendada

- Padrões: [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final), [RFC 9180 (HPKE)](https://www.rfc-editor.org/rfc/rfc9180), [RFC 9964 (ML-DSA em JOSE/COSE)](https://www.rfc-editor.org/rfc/rfc9964.html)
- Política e prazos: [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/ipd), [prazos de migração do NCSC (Reino Unido)](https://www.ncsc.gov.uk/guidance/pqc-migration-timelines), [NSA CNSA 2.0](https://www.nsa.gov/Press-Room/News-Highlights/Article/Article/3148990/nsa-releases-future-quantum-resistant-qr-algorithm-requirements-for-national-se/)
- Go: [notas do Go 1.27](https://go.dev/doc/go1.27), [Filippo Valsorda sobre ML-KEM em Go](https://words.filippo.io/mlkem768/), [Trail of Bits sobre canais laterais em bibliotecas PQ em Go](https://blog.trailofbits.com/2025/11/14/how-we-avoided-side-channels-in-our-new-post-quantum-go-cryptography-libraries/)
- Indústria: [Cloudflare, estado da internet pós-quântica em 2025](https://blog.cloudflare.com/pq-2025), [Signal SPQR](https://signal.org/blog/spqr/), [Apple iMessage PQ3](https://security.apple.com/blog/imessage-pq3/)
- Finanças: [Europol Quantum Safe Financial Forum](https://europol.europa.eu/media-press/newsroom/news/call-for-action-urgent-plan-needed-to-transition-to-post-quantum-cryptography-together), [BIS Paper 158](https://www.bis.org/publ/bppdf/bispap158.pdf)
- Telecom: [GSMA PQ.03](https://www.gsma.com/newsroom/gsma_resources/pq-03-post-quantum-cryptography-guidelines-for-telecom-use-cases)
- Saúde: [orientação de cibersegurança pré-mercado da FDA](https://www.fda.gov/regulatory-information/search-fda-guidance-documents/cybersecurity-medical-devices-quality-system-considerations-and-content-premarket-submissions)

O [guia](docs/pt-BR/GUIA.md#9-leitura-recomendada) tem a lista completa.

## Aviso

Estes são exemplos didáticos. As primitivas criptográficas vêm da biblioteca padrão do Go e da CIRCL; os protocolos montados sobre elas em `usecases/` (formatos de mensagem, cadastros de chaves, caches contra repetição) são simplificados e não passaram por auditoria. Revise-os antes de adaptá-los para produção.

## Licença

[MIT](LICENSE)
