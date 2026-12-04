# Criptografía poscuántica en Go: guía práctica

**Idiomas:** [English](../en/GUIDE.md) · [Português (Brasil)](../pt-BR/GUIA.md) · Español

Estado a diciembre de 2026, con Go 1.27.4 y Cloudflare CIRCL v1.6.5. Todos los tamaños y tiempos de esta guía salen de los ejemplos y benchmarks de este repositorio, ejecutados en un Mac con Apple Silicon.

## 1. Por qué ahora

Un ordenador cuántico lo bastante grande para ejecutar el algoritmo de Shor rompe RSA, Diffie-Hellman y las curvas elípticas (ECDH, ECDSA, Ed25519). Nadie tiene esa máquina hoy, pero dos riesgos ya son reales:

- **Almacenar ahora, descifrar después.** Un atacante graba tráfico cifrado hoy y lo descifra cuando tenga el ordenador. Cualquier dato que deba seguir siendo secreto durante 10 años o más ya está expuesto si su intercambio de claves es clásico. Por eso el intercambio de claves migró primero.
- **Firmas de larga duración.** El firmware, las raíces de confianza y los documentos firmados hoy deben seguir siendo verificables durante décadas. El riesgo a corto plazo es menor, porque falsificar una firma requiere el ordenador cuántico en el momento del ataque, pero sustituir una raíz de confianza lleva años.

La criptografía simétrica (AES, ChaCha20) y los hashes (SHA-2, SHA-3) siguen siendo seguros. El algoritmo de Grover reduce a la mitad su seguridad efectiva, así que AES-256 y SHA-256 mantienen un margen cómodo. Solo hay que cambiar la parte asimétrica.

Los reguladores ya han fijado fechas. El borrador NIST IR 8547 propone declarar obsoletos RSA y las curvas elípticas en 2030 y prohibirlos en 2035 para uso federal estadounidense. El NCSC del Reino Unido pide terminar el inventario y la planificación antes de 2028, migrar los sistemas prioritarios antes de 2031 y completar la migración antes de 2035. El CNSA 2.0 de la NSA pone primero la firma de software y firmware y los equipos de red.

## 2. Los algoritmos estandarizados

El NIST publicó los tres primeros estándares en agosto de 2024.

| Estándar | Nombre | Tipo | Base matemática | Nombre anterior |
|---|---|---|---|---|
| FIPS 203 | ML-KEM | Encapsulamiento de clave (KEM) | Retículos (Module-LWE) | CRYSTALS-Kyber |
| FIPS 204 | ML-DSA | Firma | Retículos (Module-LWE/SIS) | CRYSTALS-Dilithium |
| FIPS 205 | SLH-DSA | Firma | Solo funciones hash | SPHINCS+ |

Hay dos más en camino. FN-DSA (Falcon) será el FIPS 206, con firmas más pequeñas que ML-DSA y una implementación en tiempo constante mucho más difícil. HQC fue elegido en 2025 como KEM de respaldo, basado en códigos correctores de errores, por si algún ataque afecta a los retículos.

### Un KEM no es Diffie-Hellman

ML-KEM no es un intercambio al estilo Diffie-Hellman, donde ambas partes contribuyen por igual. Es un KEM (Key Encapsulation Mechanism) con tres operaciones:

1. El destinatario genera un par: clave de encapsulamiento (pública) y clave de desencapsulamiento (privada).
2. El emisor llama a `Encapsulate` con la clave pública y obtiene un secreto de 32 bytes y un texto cifrado.
3. El destinatario llama a `Decapsulate` con el texto cifrado y recupera el mismo secreto.

El secreto sirve de clave para criptografía simétrica. Un KEM por sí solo no cifra mensajes; para eso existe HPKE (sección 5).

### Híbridos

Los algoritmos poscuánticos son jóvenes y aún pueden tener fallos de diseño o de implementación. La práctica de la industria es combinar un algoritmo clásico con uno poscuántico, de modo que el atacante tenga que romper ambos. Los híbridos más usados:

- **X25519MLKEM768**: X25519 + ML-KEM-768. Intercambio de claves por defecto de TLS 1.3 en Go, Chrome, Firefox y Cloudflare.
- **X-Wing**: también X25519 + ML-KEM-768, pero diseñado como KEM de propósito general con clave privada de 32 bytes (draft-connolly-cfrg-xwing-kem). En Go aparece como `hpke.MLKEM768X25519()`.
- **SecP256r1MLKEM768 y SecP384r1MLKEM1024**: variantes con curvas NIST para entornos que exigen FIPS.

## 3. Qué ofrece Go, versión a versión

| Versión | Publicación | Novedades poscuánticas |
|---|---|---|
| Go 1.24 | feb. 2025 | `crypto/mlkem` (ML-KEM-768 y 1024). TLS usa X25519MLKEM768 por defecto. |
| Go 1.26 | feb. 2026 | `crypto/hpke` (RFC 9180) con KEM ML-KEM e híbridos. Interfaces `crypto.Encapsulator` y `crypto.Decapsulator`. TLS añade SecP256r1MLKEM768 y SecP384r1MLKEM1024 a los valores por defecto. `crypto/mlkem/mlkemtest` para vectores conocidos. |
| Go 1.27 | ago. 2026 | `crypto/mldsa` (ML-DSA-44, 65 y 87). `crypto/x509` lee y emite certificados ML-DSA. `crypto/tls` acepta certificados ML-DSA (esquemas `MLDSA44/65/87`). Grupo `tls.MLKEM1024` (ML-KEM puro). `crypto.MLDSAMu` para firma con μ externo. |

SLH-DSA, FN-DSA y X-Wing fuera de HPKE todavía no están en la biblioteca estándar. Para ellos usa [CIRCL](https://github.com/cloudflare/circl), mantenida por Cloudflare:

| Paquete CIRCL | Algoritmo |
|---|---|
| `sign/slhdsa` | SLH-DSA, los 12 conjuntos de parámetros de FIPS 205 |
| `sign/mldsa/mldsa44`, `mldsa65`, `mldsa87` | ML-DSA (para Go < 1.27) |
| `kem/mlkem/mlkem768`, `mlkem1024` | ML-KEM (para Go < 1.24) |
| `kem/xwing` | API directa de X-Wing |

Trail of Bits también publicó implementaciones de ML-DSA y SLH-DSA en Go puro centradas en la resistencia a canales laterales (ver lecturas recomendadas).

**Regla práctica:** usa la biblioteca estándar siempre que tenga el algoritmo. Está auditada, forma parte del módulo FIPS 140-3 de Go y recibe correcciones con cada versión. Recurre a CIRCL solo para lo que falta.

## 4. Tamaños y rendimiento

El coste de la migración aparece sobre todo en el tamaño. Valores medidos por este repositorio:

| Algoritmo | Clave pública | Clave privada guardada | Texto cifrado o firma |
|---|---|---|---|
| X25519 (clásico) | 32 B | 32 B | 32 B |
| ML-KEM-768 | 1.184 B | 64 B (semilla) | 1.088 B |
| ML-KEM-1024 | 1.568 B | 64 B (semilla) | 1.568 B |
| X-Wing / MLKEM768X25519 | 1.216 B | 32 B | 1.120 B |
| Ed25519 (clásico) | 32 B | 32 B | 64 B |
| ML-DSA-44 | 1.312 B | 32 B (semilla) | 2.420 B |
| ML-DSA-65 | 1.952 B | 32 B (semilla) | 3.309 B |
| ML-DSA-87 | 2.592 B | 32 B (semilla) | 4.627 B |
| SLH-DSA-SHA2-128s | 32 B | 64 B | 7.856 B |
| SLH-DSA-SHA2-128f | 32 B | 64 B | 17.088 B |
| SLH-DSA-SHA2-256f | 64 B | 128 B | 49.856 B |

Lo que eso significa en artefactos reales:

| Artefacto | Clásico | Poscuántico (este repositorio) |
|---|---|---|
| Certificado TLS autofirmado | unos cientos de bytes (Ed25519) | 5.525 B (ML-DSA-65) |
| Certificado de servicio emitido por una CA ML-DSA-87 | menos de 1 KB | 6.913 B |
| Token de acceso JWT | 360 B (EdDSA) | 4.695 B (ML-DSA-65) |
| Ticket de punto de venta firmado | ~350 B | 2.709 B (ML-DSA-44) |

Velocidad, medida con `make bench` (Apple Silicon, una operación):

| Operación | Tiempo |
|---|---|
| X25519: generar clave + acuerdo | 43 µs |
| ML-KEM-768: generar clave | 26 µs |
| ML-KEM-768: encapsular | 20 µs |
| ML-KEM-768: desencapsular | 29 µs |
| Ed25519: firmar / verificar | 11 µs / 23 µs |
| ML-DSA-65: firmar / verificar | 280 µs / 71 µs |
| SLH-DSA-SHA2-128f: firmar / verificar | 4,8 ms / 0,3 ms |

ML-KEM es tan rápido como X25519, así que el intercambio de claves no tiene un coste de CPU relevante. ML-DSA firma unas 26 veces más despacio que Ed25519, lo que pesa en servicios que firman miles de tokens por segundo. SLH-DSA es demasiado lento para firmar en el camino de una petición y encaja en firmas raras y duraderas.

## 5. Patrones de uso

### 5.1 Cifrar para una clave pública: HPKE (ejemplo 02)

Es el caso "cifrar un archivo para Bob", sustituto de RSA-OAEP o ECIES. Usa `crypto/hpke` con un KEM híbrido:

```go
kem := hpke.MLKEM768X25519()
sk, _ := kem.GenerateKey()                         // destinatario
pk, _ := kem.NewPublicKey(sk.PublicKey().Bytes())  // el emisor recibe los bytes

info := []byte("mi-app v1")
ct, _ := hpke.Seal(pk, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info, plaintext)
pt, _ := hpke.Open(sk, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info, ct)
```

HPKE resuelve lo que suele fallar cuando se monta KEM + cifrado simétrico a mano: derivación de clave, nonces y vínculo entre el texto cifrado del KEM y el del mensaje. El campo `info` separa aplicaciones; cambiarlo deja ilegibles los mensajes antiguos, así que trátalo como parte del formato. Para varios mensajes con un solo encapsulamiento, usa `hpke.NewSender` y `hpke.NewRecipient`; los mensajes deben abrirse en el orden en que se sellaron.

### 5.2 ML-KEM directo (ejemplo 01)

Úsalo cuando tu protocolo ya define la derivación de clave, o para aprender el mecanismo. El ejemplo construye KEM + DEM (Data Encapsulation Mechanism) con HKDF y AES-256-GCM y muestra dos detalles sorprendentes:

- `Decapsulate` con un texto cifrado manipulado **no devuelve error**. Según FIPS 203 devuelve un secreto pseudoaleatorio distinto ("rechazo implícito"), para no filtrar nada por tiempos o mensajes de error. Quien detecta la manipulación es la capa simétrica autenticada. Nunca uses el secreto del KEM sin un AEAD o MAC después.
- La clave privada se guarda como **semilla de 64 bytes** (`dk.Bytes()`), no en la forma expandida de 2.400 bytes.

### 5.3 Firmar con ML-DSA (ejemplo 03)

```go
sk, _ := mldsa.GenerateKey(mldsa.MLDSA65())
opts := &mldsa.Options{Context: "mi-app/pedidos"}
sig, _ := sk.Sign(rand.Reader, msg, opts)
err := mldsa.Verify(pk, msg, sig, opts)
```

Elección de parámetros: ML-DSA-65 es la opción razonable por defecto (comparable a AES-192). ML-DSA-44 sirve cuando el tamaño importa más, ML-DSA-87 cuando la política exige el nivel más alto.

`Context` (hasta 255 bytes) es una etiqueta de dominio firmada junto con el mensaje. Una firma hecha con el contexto "pedidos" falla con el contexto "facturas". Usa un contexto por finalidad, salvo cuando un estándar lo fija: JOSE/COSE (RFC 9964) y CMS (RFC 9882) exigen contexto vacío.

`*mldsa.PrivateKey` implementa `crypto.Signer`, así que funciona en cualquier API que acepte esa interfaz, incluidas `x509.CreateCertificate` y `tls.Certificate`. La clave privada es una semilla de 32 bytes. `Sign` mezcla aleatoriedad interna (modo "hedged") e ignora el `io.Reader`; `SignDeterministic` existe para pruebas.

### 5.4 Firmar con SLH-DSA (ejemplo 04)

Para firmas que deben durar décadas y cuya seguridad no puede depender de retículos: actualizaciones de firmware, raíces de PKI, sellos de tiempo. Las variantes `s` tienen firmas más pequeñas y firman despacio; las `f` son rápidas y más grandes. Las variantes SHA2 son más rápidas que SHAKE en CPU con instrucciones SHA. Para archivos grandes, el ejemplo muestra el modo prehash (`NewPreHashWithHash`).

### 5.5 TLS (ejemplo 06)

Si tu servicio usa Go 1.24 o posterior con un `tls.Config` por defecto, **el intercambio de claves ya es híbrido poscuántico**, como cliente y como servidor. No hay nada que hacer salvo no sobrescribir `CurvePreferences` con una lista solo clásica. Compruébalo con `conn.ConnectionState().CurveID`.

Ten en cuenta:

- Un `CurvePreferences` explícito antiguo, como `[]tls.CurveID{tls.X25519, tls.CurveP256}`, desactiva el híbrido. Búscalo en tu código.
- `GODEBUG=tlsmlkem=0` y `tlssecpmlkem=0` también lo desactivan. Desde Go 1.27, un `CurvePreferences` explícito con un grupo híbrido tiene prioridad sobre GODEBUG.
- Un ClientHello con X25519MLKEM768 supera los 1.200 bytes y ocupa más de un paquete TCP. Cortafuegos y balanceadores antiguos a veces fallan ahí. Si aparecen timeouts en el handshake tras actualizar Go, revisa el equipo intermedio antes que el código.

Para la **autenticación** poscuántica, Go 1.27 acepta certificados ML-DSA en servidor y cliente (mTLS). El ejemplo 06 levanta TLS 1.3 con X25519MLKEM768 y un certificado ML-DSA-65, sin ningún componente clásico. Usa certificados ML-DSA donde controlas ambos extremos, como mTLS entre servicios con tu propia CA. Para sitios públicos, la decisión depende de lo que acepten las CA públicas y los navegadores.

### 5.6 Firma doble durante la transición (ejemplo 07)

El ejemplo combina Ed25519 y ML-DSA-65 y solo acepta si ambas verifican. El formato es didáctico. Para X.509 y protocolos interoperables, sigue el trabajo de firmas compuestas del IETF (draft-ietf-lamps-pq-composite-sigs).

### 5.7 X-Wing fuera de HPKE (ejemplo 05)

`kem/xwing` de CIRCL expone el KEM sin la capa HPKE. El ejemplo muestra que las claves generadas con CIRCL sellan y abren mensajes en `crypto/hpke.MLKEM768X25519()`, útil para cambiar de biblioteca sin rotar claves.

## 6. Casos de uso por sector

Cada carpeta de `usecases/` es un programa ejecutable con pruebas que codifican sus propiedades de seguridad.

| Sector | Ejemplo | Algoritmos | Qué demuestra |
|---|---|---|---|
| Banca, pagos | `finance-payment-instructions` | ML-DSA-65 + HPKE X-Wing | Firmar y luego cifrar órdenes de pago, registro de participantes, control de repetición y vigencia, vínculo de identidad contra el reenvío encubierto. |
| Comercio minorista | `retail-pos-offline-receipts` | ML-DSA-44 | Terminales de punto de venta sin conexión que generan un registro de tickets firmados y encadenados por hash; el servidor detecta tickets borrados, reordenados y editados. |
| Salud | `healthcare-records` | HPKE X-Wing + AES-256-GCM | Cifrado de sobre de historias clínicas para varios destinatarios, concesión de acceso sin volver a cifrar, revocación por rotación de clave. |
| IoT, automoción, dispositivos médicos | `iot-firmware-update` | SLH-DSA-SHA2-128s | Firma de manifiestos de firmware con clave de 32 bytes en ROM, protección contra downgrade, comprobación de modelo y hash. |
| Nube, plataforma | `cloud-kms-key-rotation` | DHKEM(X25519) a X-Wing | Cifrado de sobre al estilo KMS, rotación de KEK clásica a poscuántica, reenvoltura sin tocar los datos, borrado criptográfico. |
| Microservicios | `microservices-mtls` | CA ML-DSA-87, hojas ML-DSA-65, X25519MLKEM768 | PKI poscuántica interna, identidades estilo SPIFFE, mTLS con autorización por llamante. |
| SaaS, identidad | `api-tokens-jwt` | ML-DSA-65 (RFC 9964) | JWT/JWS con `"alg":"ML-DSA-65"`, verificación estricta contra la confusión de algoritmos, impacto del tamaño en las cabeceras HTTP. |
| Gobierno, legal | `legal-long-term-signatures` | ML-DSA-65 + sello de tiempo SLH-DSA | Firmas de documentos a largo plazo que siguen siendo válidas tras la expiración o revocación posterior de la clave, gracias a un sello de tiempo basado en hash. |

Notas por sector:

- **Finanzas** tiene uno de los horizontes de confidencialidad más largos (registros de transacciones conservados durante años) y los reguladores más exigentes. El Quantum Safe Financial Forum de Europol, el BIS y FS-ISAC han publicado llamamientos para empezar a migrar ya.
- **Salud** maneja datos sensibles durante toda la vida del paciente, objetivo prioritario de "almacenar ahora, descifrar después". La guía de ciberseguridad precomercialización de la FDA pide a los fabricantes tener en cuenta la criptografía durante toda la vida útil del dispositivo.
- **IoT y sistemas embebidos** permanecen desplegados de 10 a 20 años con claves grabadas en hardware, así que las claves de firma de firmware elegidas hoy deben sobrevivir a la transición cuántica. El CNSA 2.0 pone la firma de firmware en primer lugar por ese motivo.
- **Telecomunicaciones** cuenta con las directrices GSMA PQ.03, que relacionan la PQC con protocolos como TLS e IPsec.

## 7. Hoja de ruta de migración

1. **Inventario.** Enumera dónde hay criptografía asimétrica: TLS (entrante y saliente), mTLS, JWT/JWS, firma de artefactos, cifrado de datos en reposo con clave pública, SSH, VPN, HSM y KMS. Para cada uno, anota cuánto tiempo deben seguir secretos los datos o válida la firma.
2. **Primero el intercambio de claves.** Actualiza a Go 1.24+ y elimina los `CurvePreferences` solo clásicos. Para cifrar datos con clave pública, sustituye RSA-OAEP o ECIES por HPKE con `MLKEM768X25519`.
3. **Agilidad criptográfica.** Guarda junto a cada clave y texto cifrado el identificador del algoritmo (ID de KEM HPKE, OID del certificado). Sin él, la próxima migración, a HQC o FN-DSA, obliga a reprocesarlo todo a ciegas. El caso `cloud-kms-key-rotation` muestra el patrón.
4. **Firmas internas.** Donde controlas firmante y verificador (tokens entre servicios, firma de artefactos de compilación), adopta ML-DSA-65 o firma doble.
5. **PKI.** Planifica tu CA interna con ML-DSA o SLH-DSA en la raíz. Una raíz SLH-DSA tiene una firma grande, pero se verifica pocas veces.
6. **Medir.** Tamaño del handshake, latencia p99, tamaño de los tokens. Los JWT con ML-DSA superan los 4 KB y pueden romper los límites de cabeceras HTTP.

## 8. Errores comunes

- **Usar el secreto del KEM sin autenticación.** Por el rechazo implícito, un texto cifrado manipulado produce un secreto aparentemente válido pero erróneo. Deriva siempre con HKDF y usa un AEAD, o usa HPKE.
- **Guardar la clave expandida.** Guarda la semilla (`Bytes()`). Es más pequeña, es el formato recomendado por FIPS 203/204 y evita incompatibilidades entre bibliotecas.
- **Confundir parámetros al deserializar.** `mldsa.NewPublicKey` recibe el conjunto de parámetros explícitamente. Guárdalo junto a la clave.
- **Contexto vacío en todo.** Un contexto por finalidad impide reutilizar firmas entre dominios, salvo donde un estándar exige contexto vacío.
- **Implementar el algoritmo desde cero.** Los retículos requieren aritmética en tiempo constante, muestreo correcto y manejo cuidadoso de los rechazos. Usa una biblioteca auditada.
- **Herramientas con Go antiguo.** El módulo declara `go 1.27`. Si el `gopls` de tu editor usa Go 1.26, mostrará `could not import crypto/mldsa`. Instala Go 1.27 o deja que `GOTOOLCHAIN=auto` descargue la versión de `go.mod`.
- **FIPS 140-3.** Con el módulo criptográfico FIPS v1.0.0 de Go, `crypto/mldsa` devuelve errores. Hace falta el módulo v1.26.0 o posterior.

## 9. Lecturas recomendadas

Estándares y políticas

- [FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 205 (SLH-DSA)](https://csrc.nist.gov/pubs/fips/205/final)
- [NIST IR 8547: transición a los estándares de criptografía poscuántica](https://csrc.nist.gov/pubs/ir/8547/ipd)
- [NCSC (Reino Unido): plazos para migrar a la criptografía poscuántica](https://www.ncsc.gov.uk/guidance/pqc-migration-timelines)
- [NSA: requisitos de algoritmos resistentes a la computación cuántica del CNSA 2.0](https://www.nsa.gov/Press-Room/News-Highlights/Article/Article/3148990/nsa-releases-future-quantum-resistant-qr-algorithm-requirements-for-national-se/)
- [RFC 9180: HPKE](https://www.rfc-editor.org/rfc/rfc9180), [RFC 9881: ML-DSA en X.509](https://www.rfc-editor.org/rfc/rfc9881), [RFC 9882: ML-DSA en CMS](https://www.rfc-editor.org/rfc/rfc9882.html), [RFC 9964: ML-DSA en JOSE y COSE](https://www.rfc-editor.org/rfc/rfc9964.html)
- [Borrador del KEM X-Wing](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/), [borrador de ML-DSA compuesto](https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-sigs/)

Go

- [Notas de Go 1.27](https://go.dev/doc/go1.27), [Go 1.26](https://go.dev/doc/go1.26), [Go 1.24](https://go.dev/doc/go1.24)
- Documentación: [crypto/mlkem](https://pkg.go.dev/crypto/mlkem), [crypto/mldsa](https://pkg.go.dev/crypto/mldsa), [crypto/hpke](https://pkg.go.dev/crypto/hpke)
- Filippo Valsorda: [ML-KEM-768 en Go](https://words.filippo.io/mlkem768/), [usar semillas como claves ML-KEM](https://words.filippo.io/ml-kem-seeds/), [polinomios suficientes para implementar Kyber](https://words.filippo.io/kyber-math/), [plazos del ordenador cuántico](https://words.filippo.io/crqc-timeline)
- Trail of Bits: [cómo evitamos canales laterales en bibliotecas poscuánticas en Go](https://blog.trailofbits.com/2025/11/14/how-we-avoided-side-channels-in-our-new-post-quantum-go-cryptography-libraries/)
- [Cloudflare CIRCL](https://github.com/cloudflare/circl)

Internet y mensajería

- Cloudflare: [estado de Internet poscuántica en 2025](https://blog.cloudflare.com/pq-2025), [hoja de ruta poscuántica](https://blog.cloudflare.com/post-quantum-roadmap), [ML-DSA will have to do](https://blog.cloudflare.com/ml-dsa-will-have-to-do/)
- Chromium: [protegiendo el tráfico de Chrome con KEM Kyber híbrido](https://blog.chromium.org/2023/08/protecting-chrome-traffic-with-hybrid.html)
- Signal: [Signal Protocol y ratchets poscuánticos (SPQR)](https://signal.org/blog/spqr/)
- Apple: [iMessage con PQ3](https://security.apple.com/blog/imessage-pq3/)
- [Open Quantum Safe](https://openquantumsafe.org/)

Por sector

- Finanzas: [llamamiento del Quantum Safe Financial Forum de Europol](https://europol.europa.eu/media-press/newsroom/news/call-for-action-urgent-plan-needed-to-transition-to-post-quantum-cryptography-together), [BIS Paper 158: preparación cuántica del sistema financiero](https://www.bis.org/publ/bppdf/bispap158.pdf), [FS-ISAC sobre un calendario global de PQC](https://www.fsisac.com/newsroom/fs-isac-urges-global-coordination-for-migration-to-post-quantum-cryptography-in-financial-services)
- Telecomunicaciones: [GSMA PQ.03, directrices de criptografía poscuántica para telecomunicaciones](https://www.gsma.com/newsroom/gsma_resources/pq-03-post-quantum-cryptography-guidelines-for-telecom-use-cases)
- Salud y dispositivos médicos: [guía de ciberseguridad precomercialización de la FDA](https://www.fda.gov/regulatory-information/search-fda-guidance-documents/cybersecurity-medical-devices-quality-system-considerations-and-content-premarket-submissions)
