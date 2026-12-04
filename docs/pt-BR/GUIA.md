# Criptografia pós-quântica em Go: guia prático

**Idiomas:** [English](../en/GUIDE.md) · Português (Brasil) · [Español](../es/GUIA.md)

Estado em dezembro de 2026, com Go 1.27.4 e Cloudflare CIRCL v1.6.5. Todos os tamanhos e tempos deste guia saem dos exemplos e benchmarks deste repositório, rodados num Mac com Apple Silicon.

## 1. Por que agora

Um computador quântico grande o bastante para rodar o algoritmo de Shor quebra RSA, Diffie-Hellman e curvas elípticas (ECDH, ECDSA, Ed25519). Ninguém tem essa máquina hoje, mas dois riscos já são concretos:

- **Colher agora, decifrar depois.** Um atacante grava tráfego cifrado hoje e decifra quando tiver o computador. Qualquer dado que precise continuar secreto por 10 anos ou mais já está exposto se a troca de chaves for clássica. Por isso a troca de chaves migrou primeiro.
- **Assinaturas de vida longa.** Firmware, raízes de confiança e documentos assinados hoje precisam continuar verificáveis por décadas. O risco de curto prazo é menor, porque forjar uma assinatura exige o computador quântico no momento do ataque, mas trocar uma raiz de confiança leva anos.

Criptografia simétrica (AES, ChaCha20) e hashes (SHA-2, SHA-3) continuam seguros. O algoritmo de Grover reduz a segurança efetiva pela metade, então AES-256 e SHA-256 seguem com margem confortável. Só a parte assimétrica precisa mudar.

Os reguladores já definiram datas. O rascunho do NIST IR 8547 propõe depreciar RSA e curvas elípticas em 2030 e proibi-los em 2035 para uso federal americano. O NCSC do Reino Unido pede que as organizações terminem o levantamento e o planejamento até 2028, migrem os sistemas prioritários até 2031 e concluam a migração até 2035. O CNSA 2.0 da NSA coloca assinatura de software e firmware e equipamentos de rede na frente.

## 2. Os algoritmos padronizados

O NIST publicou os três primeiros padrões em agosto de 2024.

| Padrão | Nome | Tipo | Base matemática | Nome antigo |
|---|---|---|---|---|
| FIPS 203 | ML-KEM | Encapsulamento de chave (KEM) | Reticulados (Module-LWE) | CRYSTALS-Kyber |
| FIPS 204 | ML-DSA | Assinatura | Reticulados (Module-LWE/SIS) | CRYSTALS-Dilithium |
| FIPS 205 | SLH-DSA | Assinatura | Só funções de hash | SPHINCS+ |

Outros dois estão a caminho. FN-DSA (Falcon) virá como FIPS 206, com assinaturas menores que ML-DSA e implementação em tempo constante bem mais difícil. HQC foi escolhido em 2025 como KEM reserva, baseado em códigos corretores de erro, para o caso de algum ataque atingir reticulados.

### KEM não é Diffie-Hellman

ML-KEM não é uma troca no estilo Diffie-Hellman, em que os dois lados contribuem igualmente. É um KEM (Key Encapsulation Mechanism), com três operações:

1. O destinatário gera um par: chave de encapsulamento (pública) e chave de decapsulamento (privada).
2. O remetente chama `Encapsulate` na chave pública e recebe um segredo de 32 bytes e um ciphertext.
3. O destinatário chama `Decapsulate` no ciphertext e obtém o mesmo segredo.

O segredo serve de chave para criptografia simétrica. Um KEM sozinho não cifra mensagens; para isso existe HPKE (seção 5).

### Híbridos

Os algoritmos pós-quânticos são novos e ainda podem ter falhas de projeto ou de implementação. A prática da indústria é combinar um algoritmo clássico com um pós-quântico, de modo que o atacante precise quebrar os dois. Os híbridos mais usados:

- **X25519MLKEM768**: X25519 + ML-KEM-768. Troca de chaves padrão do TLS 1.3 no Go, Chrome, Firefox e Cloudflare.
- **X-Wing**: também X25519 + ML-KEM-768, mas desenhado como KEM genérico com chave privada de 32 bytes (draft-connolly-cfrg-xwing-kem). No Go aparece como `hpke.MLKEM768X25519()`.
- **SecP256r1MLKEM768 e SecP384r1MLKEM1024**: variantes com curvas NIST, para ambientes que exigem FIPS.

## 3. O que o Go oferece, versão por versão

| Versão | Lançamento | Novidades pós-quânticas |
|---|---|---|
| Go 1.24 | fev/2025 | `crypto/mlkem` (ML-KEM-768 e 1024). TLS passa a usar X25519MLKEM768 por padrão. |
| Go 1.26 | fev/2026 | `crypto/hpke` (RFC 9180) com KEMs ML-KEM e híbridos. Interfaces `crypto.Encapsulator` e `crypto.Decapsulator`. TLS adiciona SecP256r1MLKEM768 e SecP384r1MLKEM1024 ao padrão. `crypto/mlkem/mlkemtest` para vetores conhecidos. |
| Go 1.27 | ago/2026 | `crypto/mldsa` (ML-DSA-44, 65 e 87). `crypto/x509` lê e emite certificados ML-DSA. `crypto/tls` aceita certificados ML-DSA (esquemas `MLDSA44/65/87`). Grupo `tls.MLKEM1024` (ML-KEM puro). `crypto.MLDSAMu` para assinatura com μ externo. |

SLH-DSA, FN-DSA e X-Wing fora do HPKE ainda não estão na biblioteca padrão. Para eles use a [CIRCL](https://github.com/cloudflare/circl), mantida pela Cloudflare:

| Pacote CIRCL | Algoritmo |
|---|---|
| `sign/slhdsa` | SLH-DSA, os 12 parâmetros do FIPS 205 |
| `sign/mldsa/mldsa44`, `mldsa65`, `mldsa87` | ML-DSA (para Go < 1.27) |
| `kem/mlkem/mlkem768`, `mlkem1024` | ML-KEM (para Go < 1.24) |
| `kem/xwing` | X-Wing com API crua |

A Trail of Bits também publicou implementações de ML-DSA e SLH-DSA em Go puro com foco em resistência a canais laterais (veja a leitura recomendada).

**Regra prática:** use a biblioteca padrão sempre que o algoritmo existir nela. Ela é auditada, faz parte do módulo FIPS 140-3 do Go e recebe correções a cada versão. Recorra à CIRCL só para o que falta.

## 4. Tamanhos e desempenho

O custo da migração aparece sobretudo no tamanho. Valores medidos por este repositório:

| Algoritmo | Chave pública | Chave privada guardada | Ciphertext ou assinatura |
|---|---|---|---|
| X25519 (clássico) | 32 B | 32 B | 32 B |
| ML-KEM-768 | 1.184 B | 64 B (semente) | 1.088 B |
| ML-KEM-1024 | 1.568 B | 64 B (semente) | 1.568 B |
| X-Wing / MLKEM768X25519 | 1.216 B | 32 B | 1.120 B |
| Ed25519 (clássico) | 32 B | 32 B | 64 B |
| ML-DSA-44 | 1.312 B | 32 B (semente) | 2.420 B |
| ML-DSA-65 | 1.952 B | 32 B (semente) | 3.309 B |
| ML-DSA-87 | 2.592 B | 32 B (semente) | 4.627 B |
| SLH-DSA-SHA2-128s | 32 B | 64 B | 7.856 B |
| SLH-DSA-SHA2-128f | 32 B | 64 B | 17.088 B |
| SLH-DSA-SHA2-256f | 64 B | 128 B | 49.856 B |

O que isso significa em artefatos reais:

| Artefato | Clássico | Pós-quântico (este repositório) |
|---|---|---|
| Certificado TLS autoassinado | algumas centenas de bytes (Ed25519) | 5.525 B (ML-DSA-65) |
| Certificado de serviço emitido por CA ML-DSA-87 | menos de 1 KB | 6.913 B |
| Token de acesso JWT | 360 B (EdDSA) | 4.695 B (ML-DSA-65) |
| Cupom de PDV assinado | ~350 B | 2.709 B (ML-DSA-44) |

Velocidade, medida com `make bench` (Apple Silicon, uma operação):

| Operação | Tempo |
|---|---|
| X25519: gerar chave + acordo | 43 µs |
| ML-KEM-768: gerar chave | 26 µs |
| ML-KEM-768: encapsular | 20 µs |
| ML-KEM-768: decapsular | 29 µs |
| Ed25519: assinar / verificar | 11 µs / 23 µs |
| ML-DSA-65: assinar / verificar | 280 µs / 71 µs |
| SLH-DSA-SHA2-128f: assinar / verificar | 4,8 ms / 0,3 ms |

ML-KEM é tão rápido quanto X25519, então a troca de chaves não tem custo de CPU relevante. ML-DSA assina cerca de 26 vezes mais devagar que Ed25519, o que pesa em serviços que assinam milhares de tokens por segundo. SLH-DSA é lento demais para assinar no caminho de uma requisição e serve para assinaturas raras e duradouras.

## 5. Padrões de uso

### 5.1 Cifrar para uma chave pública: HPKE (exemplo 02)

É o caso "cifrar um arquivo para o Bob", substituto de RSA-OAEP ou ECIES. Use `crypto/hpke` com KEM híbrido:

```go
kem := hpke.MLKEM768X25519()
sk, _ := kem.GenerateKey()                         // destinatário
pk, _ := kem.NewPublicKey(sk.PublicKey().Bytes())  // remetente recebe os bytes

info := []byte("minha-app v1")
ct, _ := hpke.Seal(pk, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info, plaintext)
pt, _ := hpke.Open(sk, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info, ct)
```

HPKE resolve o que costuma dar errado quando se monta KEM + cifra simétrica à mão: derivação de chave, nonce e vínculo entre o ciphertext do KEM e o da mensagem. O campo `info` separa aplicações, e mudá-lo torna mensagens antigas ilegíveis, então trate-o como parte do formato. Para várias mensagens com um único encapsulamento, use `hpke.NewSender` e `hpke.NewRecipient`; as mensagens precisam ser abertas na ordem em que foram seladas.

### 5.2 ML-KEM cru (exemplo 01)

Use quando seu protocolo já define a derivação de chave, ou para aprender o mecanismo. O exemplo monta KEM + DEM (Data Encapsulation Mechanism) com HKDF e AES-256-GCM e mostra dois detalhes que surpreendem:

- `Decapsulate` com ciphertext adulterado **não devolve erro**. Pelo FIPS 203 ela devolve um segredo pseudoaleatório diferente ("rejeição implícita"), para não vazar nada por tempo ou mensagem de erro. Quem detecta a adulteração é a camada simétrica autenticada. Nunca use o segredo do KEM sem um AEAD ou MAC depois.
- A chave privada é guardada como **semente de 64 bytes** (`dk.Bytes()`), e não na forma expandida de 2.400 bytes.

### 5.3 Assinar com ML-DSA (exemplo 03)

```go
sk, _ := mldsa.GenerateKey(mldsa.MLDSA65())
opts := &mldsa.Options{Context: "minha-app/pedidos"}
sig, _ := sk.Sign(rand.Reader, msg, opts)
err := mldsa.Verify(pk, msg, sig, opts)
```

Escolha de parâmetro: ML-DSA-65 é o padrão razoável (comparável a AES-192). ML-DSA-44 serve quando tamanho importa mais, ML-DSA-87 quando a política exige o nível mais alto.

O `Context` (até 255 bytes) é um rótulo de domínio assinado junto com a mensagem. Uma assinatura feita com contexto "pedidos" falha com contexto "faturas". Use um contexto por finalidade, salvo quando um padrão o fixa: JOSE/COSE (RFC 9964) e CMS (RFC 9882) exigem contexto vazio.

`*mldsa.PrivateKey` implementa `crypto.Signer`, então funciona em qualquer API que aceite essa interface, inclusive `x509.CreateCertificate` e `tls.Certificate`. A chave privada é uma semente de 32 bytes. `Sign` mistura aleatoriedade interna (modo "hedged") e ignora o `io.Reader`; `SignDeterministic` existe para testes.

### 5.4 Assinar com SLH-DSA (exemplo 04)

Para assinaturas que precisam durar décadas e cuja segurança não pode depender de reticulados: atualizações de firmware, raízes de PKI, carimbos de tempo. As variantes `s` têm assinatura menor e assinam devagar; as `f` são rápidas e maiores. As variantes SHA2 rodam mais rápido que SHAKE em CPUs com instrução SHA. Para arquivos grandes, o exemplo mostra o modo pré-hash (`NewPreHashWithHash`).

### 5.5 TLS (exemplo 06)

Se o seu serviço usa Go 1.24 ou mais novo com `tls.Config` padrão, **a troca de chaves já é híbrida pós-quântica**, como cliente e como servidor. Não há nada a fazer além de não sobrescrever `CurvePreferences` com uma lista só clássica. Confira com `conn.ConnectionState().CurveID`.

Pontos de atenção:

- Um `CurvePreferences` explícito antigo, como `[]tls.CurveID{tls.X25519, tls.CurveP256}`, desliga o híbrido. Procure por isso no código.
- `GODEBUG=tlsmlkem=0` e `tlssecpmlkem=0` também desligam. Desde o Go 1.27, um `CurvePreferences` explícito com um grupo híbrido vence o GODEBUG.
- O ClientHello com X25519MLKEM768 passa de 1.200 bytes e ocupa mais de um pacote TCP. Firewalls e balanceadores antigos às vezes quebram nesse ponto. Se aparecerem timeouts no handshake depois de atualizar o Go, investigue o equipamento intermediário antes do código.

Para **autenticação** pós-quântica, o Go 1.27 aceita certificados ML-DSA em servidor e cliente (mTLS). O exemplo 06 sobe um TLS 1.3 com X25519MLKEM768 e certificado ML-DSA-65, sem nenhum componente clássico. Use certificados ML-DSA onde você controla os dois lados, como mTLS entre serviços com CA própria. Para sites públicos, a decisão depende do que CAs públicas e navegadores aceitam.

### 5.6 Assinatura dupla na transição (exemplo 07)

O exemplo combina Ed25519 e ML-DSA-65 e só aceita se ambas verificarem. O formato é didático. Para X.509 e protocolos com interoperabilidade, acompanhe as composite signatures do IETF (draft-ietf-lamps-pq-composite-sigs).

### 5.7 X-Wing fora do HPKE (exemplo 05)

O `kem/xwing` da CIRCL expõe o KEM sem a camada HPKE. O exemplo mostra que chaves geradas na CIRCL fecham e abrem mensagens em `crypto/hpke.MLKEM768X25519()`, útil para trocar de biblioteca sem trocar chaves.

## 6. Casos de uso por setor

Cada pasta em `usecases/` é um programa executável com testes que codificam suas propriedades de segurança.

| Setor | Exemplo | Algoritmos | O que demonstra |
|---|---|---|---|
| Bancos, pagamentos | `finance-payment-instructions` | ML-DSA-65 + HPKE X-Wing | Assinar e depois cifrar ordens de pagamento, cadastro de participantes, checagem de repetição e validade, vínculo de identidade contra reencaminhamento disfarçado. |
| Varejo | `retail-pos-offline-receipts` | ML-DSA-44 | Terminais de PDV offline gerando um registro de cupons assinados e encadeados por hash; o servidor detecta cupons apagados, reordenados e editados. |
| Saúde | `healthcare-records` | HPKE X-Wing + AES-256-GCM | Cifragem em envelope de prontuários para vários destinatários, concessão de acesso sem recifrar, revogação por rotação de chave. |
| IoT, automotivo, dispositivos médicos | `iot-firmware-update` | SLH-DSA-SHA2-128s | Assinatura de manifesto de firmware com chave de 32 bytes em ROM, proteção contra downgrade, checagem de modelo e hash. |
| Nuvem, plataforma | `cloud-kms-key-rotation` | DHKEM(X25519) para X-Wing | Cifragem em envelope estilo KMS, rotação de KEK clássica para pós-quântica, re-embrulho sem tocar nos dados, destruição criptográfica. |
| Microsserviços | `microservices-mtls` | CA ML-DSA-87, folhas ML-DSA-65, X25519MLKEM768 | PKI pós-quântica interna, identidades estilo SPIFFE, mTLS com autorização por chamador. |
| SaaS, identidade | `api-tokens-jwt` | ML-DSA-65 (RFC 9964) | JWT/JWS com `"alg":"ML-DSA-65"`, verificação estrita contra confusão de algoritmo, impacto do tamanho nos cabeçalhos HTTP. |
| Governo, jurídico | `legal-long-term-signatures` | ML-DSA-65 + carimbo de tempo SLH-DSA | Assinaturas de documentos de longo prazo que continuam válidas após expiração ou revogação posterior da chave, graças a um carimbo de tempo baseado em hash. |

Notas por setor:

- **Finanças** tem um dos maiores horizontes de sigilo (registros de transações guardados por anos) e os reguladores mais exigentes. O Quantum Safe Financial Forum da Europol, o BIS e o FS-ISAC publicaram chamados para começar a migração agora.
- **Saúde** lida com dados sensíveis pela vida inteira do paciente, alvo preferencial de "colher agora, decifrar depois". A orientação de cibersegurança pré-mercado da FDA pede que fabricantes considerem a criptografia durante toda a vida útil do dispositivo.
- **IoT e embarcados** ficam em campo por 10 a 20 anos com chaves gravadas em hardware, então chaves de assinatura de firmware escolhidas hoje precisam sobreviver à transição quântica. O CNSA 2.0 coloca a assinatura de firmware em primeiro lugar por esse motivo.
- **Telecom** tem as diretrizes GSMA PQ.03, que relacionam PQC a protocolos como TLS e IPsec.

## 7. Roteiro de migração

1. **Inventário.** Liste onde há criptografia assimétrica: TLS (entrada e saída), mTLS, JWT/JWS, assinatura de artefatos, cifragem de dados em repouso com chave pública, SSH, VPN, HSM e KMS. Para cada item, anote por quanto tempo o dado precisa continuar secreto ou a assinatura válida.
2. **Troca de chaves primeiro.** Atualize para Go 1.24+ e remova `CurvePreferences` só clássicos. Para cifrar dados com chave pública, troque RSA-OAEP ou ECIES por HPKE com `MLKEM768X25519`.
3. **Agilidade criptográfica.** Grave junto de cada chave e ciphertext o identificador do algoritmo (ID do KEM HPKE, OID do certificado). Sem isso, a próxima migração, para HQC ou FN-DSA, exige reprocessar tudo às cegas. O caso `cloud-kms-key-rotation` mostra o padrão.
4. **Assinaturas internas.** Onde você controla assinante e verificador (tokens entre serviços, assinatura de artefatos de build), adote ML-DSA-65 ou assinatura dupla.
5. **PKI.** Planeje a CA interna com ML-DSA ou SLH-DSA na raiz. Uma raiz SLH-DSA tem assinatura grande, mas é verificada raramente.
6. **Medir.** Tamanho de handshake, latência p99, tamanho de token. JWTs com ML-DSA passam de 4 KB e podem estourar limites de cabeçalho HTTP.

## 8. Armadilhas comuns

- **Usar o segredo do KEM sem autenticação.** Por causa da rejeição implícita, um ciphertext adulterado gera um segredo de aparência válida e errado. Sempre derive com HKDF e use AEAD, ou use HPKE.
- **Guardar a chave expandida.** Guarde a semente (`Bytes()`). É menor, é o formato recomendado pelo FIPS 203/204 e evita incompatibilidade entre bibliotecas.
- **Confundir parâmetros na desserialização.** `mldsa.NewPublicKey` recebe o parâmetro explicitamente. Guarde o parâmetro junto da chave.
- **Contexto vazio em tudo.** Um contexto por finalidade impede reaproveitar assinaturas entre domínios, salvo onde um padrão exige contexto vazio.
- **Implementar o algoritmo do zero.** Reticulados exigem aritmética em tempo constante, amostragem correta e tratamento cuidadoso de rejeições. Use biblioteca auditada.
- **Ferramentas com Go antigo.** O módulo declara `go 1.27`. Se o `gopls` do editor usar Go 1.26, ele acusa `could not import crypto/mldsa`. Instale o Go 1.27 ou deixe `GOTOOLCHAIN=auto` baixar a versão do `go.mod`.
- **FIPS 140-3.** Com o módulo criptográfico FIPS v1.0.0 do Go, `crypto/mldsa` devolve erro. É preciso o módulo v1.26.0 ou mais novo.

## 9. Leitura recomendada

Padrões e política

- [FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 205 (SLH-DSA)](https://csrc.nist.gov/pubs/fips/205/final)
- [NIST IR 8547: transição para padrões de criptografia pós-quântica](https://csrc.nist.gov/pubs/ir/8547/ipd)
- [NCSC (Reino Unido): prazos para migração à criptografia pós-quântica](https://www.ncsc.gov.uk/guidance/pqc-migration-timelines)
- [NSA: requisitos de algoritmos resistentes a quântica do CNSA 2.0](https://www.nsa.gov/Press-Room/News-Highlights/Article/Article/3148990/nsa-releases-future-quantum-resistant-qr-algorithm-requirements-for-national-se/)
- [RFC 9180: HPKE](https://www.rfc-editor.org/rfc/rfc9180), [RFC 9881: ML-DSA em X.509](https://www.rfc-editor.org/rfc/rfc9881), [RFC 9882: ML-DSA em CMS](https://www.rfc-editor.org/rfc/rfc9882.html), [RFC 9964: ML-DSA em JOSE e COSE](https://www.rfc-editor.org/rfc/rfc9964.html)
- [Rascunho do KEM X-Wing](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/), [rascunho de ML-DSA composto](https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-sigs/)

Go

- [Notas do Go 1.27](https://go.dev/doc/go1.27), [Go 1.26](https://go.dev/doc/go1.26), [Go 1.24](https://go.dev/doc/go1.24)
- Documentação: [crypto/mlkem](https://pkg.go.dev/crypto/mlkem), [crypto/mldsa](https://pkg.go.dev/crypto/mldsa), [crypto/hpke](https://pkg.go.dev/crypto/hpke)
- Filippo Valsorda: [ML-KEM-768 em Go](https://words.filippo.io/mlkem768/), [use sementes como chaves ML-KEM](https://words.filippo.io/ml-kem-seeds/), [polinômios suficientes para implementar Kyber](https://words.filippo.io/kyber-math/), [prazos do computador quântico](https://words.filippo.io/crqc-timeline)
- Trail of Bits: [como evitamos canais laterais em bibliotecas pós-quânticas em Go](https://blog.trailofbits.com/2025/11/14/how-we-avoided-side-channels-in-our-new-post-quantum-go-cryptography-libraries/)
- [Cloudflare CIRCL](https://github.com/cloudflare/circl)

Internet e mensageria

- Cloudflare: [estado da internet pós-quântica em 2025](https://blog.cloudflare.com/pq-2025), [roteiro pós-quântico](https://blog.cloudflare.com/post-quantum-roadmap), [ML-DSA will have to do](https://blog.cloudflare.com/ml-dsa-will-have-to-do/)
- Chromium: [protegendo o tráfego do Chrome com KEM Kyber híbrido](https://blog.chromium.org/2023/08/protecting-chrome-traffic-with-hybrid.html)
- Signal: [Signal Protocol e ratchets pós-quânticos (SPQR)](https://signal.org/blog/spqr/)
- Apple: [iMessage com PQ3](https://security.apple.com/blog/imessage-pq3/)
- [Open Quantum Safe](https://openquantumsafe.org/)

Por setor

- Finanças: [chamado do Quantum Safe Financial Forum da Europol](https://europol.europa.eu/media-press/newsroom/news/call-for-action-urgent-plan-needed-to-transition-to-post-quantum-cryptography-together), [BIS Paper 158: prontidão quântica do sistema financeiro](https://www.bis.org/publ/bppdf/bispap158.pdf), [FS-ISAC sobre um cronograma global de PQC](https://www.fsisac.com/newsroom/fs-isac-urges-global-coordination-for-migration-to-post-quantum-cryptography-in-financial-services)
- Telecom: [GSMA PQ.03, diretrizes de criptografia pós-quântica para telecom](https://www.gsma.com/newsroom/gsma_resources/pq-03-post-quantum-cryptography-guidelines-for-telecom-use-cases)
- Saúde e dispositivos médicos: [orientação de cibersegurança pré-mercado da FDA](https://www.fda.gov/regulatory-information/search-fda-guidance-documents/cybersecurity-medical-devices-quality-system-considerations-and-content-premarket-submissions)
