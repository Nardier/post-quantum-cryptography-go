// Use case: SaaS / identity — post-quantum JWT access tokens (JWS with ML-DSA).
//
// RFC 9964 ("ML-DSA for JOSE and COSE") registers the JOSE algorithms
// "ML-DSA-44", "ML-DSA-65" and "ML-DSA-87" and requires an empty ML-DSA
// context string. This example issues and verifies compact JWS tokens with
// "ML-DSA-65" using only the standard library, and compares their size with
// an Ed25519 ("EdDSA") token.
//
// Verification rules that prevent classic JWT bugs:
//   - The algorithm is fixed by the verifier's key, never taken from the
//     token header ("alg": "none" and algorithm confusion are rejected).
//   - "kid" selects the key; unknown kids are rejected.
//   - exp, nbf and aud are mandatory and checked.
package main

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"
)

const alg = "ML-DSA-65"

var b64 = base64.RawURLEncoding

type Header struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
}

type Claims struct {
	Iss   string `json:"iss"`
	Sub   string `json:"sub"`
	Aud   string `json:"aud"`
	Exp   int64  `json:"exp"`
	Nbf   int64  `json:"nbf"`
	Iat   int64  `json:"iat"`
	Scope string `json:"scope,omitempty"`
}

// emptyCtx: RFC 9964 mandates an empty context for JOSE.
var emptyCtx = &mldsa.Options{}

// Issue signs claims into a compact JWS.
func Issue(sk *mldsa.PrivateKey, kid string, c Claims) (string, error) {
	h, _ := json.Marshal(Header{Alg: alg, Typ: "JWT", Kid: kid})
	p, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	signingInput := b64.EncodeToString(h) + "." + b64.EncodeToString(p)
	sig, err := sk.Sign(rand.Reader, []byte(signingInput), emptyCtx)
	if err != nil {
		return "", err
	}
	return signingInput + "." + b64.EncodeToString(sig), nil
}

var (
	ErrMalformed = errors.New("malformed token")
	ErrAlg       = errors.New("unexpected alg")
	ErrKid       = errors.New("unknown kid")
	ErrSignature = errors.New("invalid signature")
	ErrExpired   = errors.New("token expired or not yet valid")
	ErrAudience  = errors.New("wrong audience")
)

// Verifier holds trusted keys by kid (published by the issuer as a key set).
type Verifier struct {
	Keys     map[string]*mldsa.PublicKey
	Audience string
	Now      func() time.Time
	Leeway   time.Duration
}

func (v *Verifier) Verify(token string) (*Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, ErrMalformed
	}
	hb, err1 := b64.DecodeString(parts[0])
	pb, err2 := b64.DecodeString(parts[1])
	sig, err3 := b64.DecodeString(parts[2])
	if err := errors.Join(err1, err2, err3); err != nil {
		return nil, ErrMalformed
	}
	var h Header
	if err := json.Unmarshal(hb, &h); err != nil {
		return nil, ErrMalformed
	}
	if h.Alg != alg {
		return nil, fmt.Errorf("%w: %q", ErrAlg, h.Alg)
	}
	pk, ok := v.Keys[h.Kid]
	if !ok {
		return nil, ErrKid
	}
	if err := mldsa.Verify(pk, []byte(parts[0]+"."+parts[1]), sig, emptyCtx); err != nil {
		return nil, ErrSignature
	}
	var c Claims
	if err := json.Unmarshal(pb, &c); err != nil {
		return nil, ErrMalformed
	}
	now := v.Now().Unix()
	if c.Exp == 0 || now > c.Exp+int64(v.Leeway.Seconds()) || now < c.Nbf-int64(v.Leeway.Seconds()) {
		return nil, ErrExpired
	}
	if c.Aud != v.Audience {
		return nil, ErrAudience
	}
	return &c, nil
}

// ed25519Token builds an equivalent EdDSA JWT, only for size comparison.
func ed25519Token(c Claims) string {
	_, sk, _ := ed25519.GenerateKey(rand.Reader)
	h, _ := json.Marshal(Header{Alg: "EdDSA", Typ: "JWT", Kid: "ed-2026-01"})
	p, _ := json.Marshal(c)
	in := b64.EncodeToString(h) + "." + b64.EncodeToString(p)
	return in + "." + b64.EncodeToString(ed25519.Sign(sk, []byte(in)))
}

func main() {
	sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		log.Fatal(err)
	}
	now := time.Now()
	claims := Claims{
		Iss: "https://auth.example.com", Sub: "user:8812", Aud: "https://api.example.com",
		Iat: now.Unix(), Nbf: now.Unix(), Exp: now.Add(15 * time.Minute).Unix(), Scope: "orders:read",
	}
	tok, err := Issue(sk, "mldsa-2026-12", claims)
	if err != nil {
		log.Fatal(err)
	}
	ed := ed25519Token(claims)
	fmt.Printf("ML-DSA-65 JWT: %d bytes | EdDSA JWT: %d bytes (%.0fx)\n", len(tok), len(ed), float64(len(tok))/float64(len(ed)))
	fmt.Println("tip: an 'Authorization: Bearer' header this size can hit 8 KB proxy limits when combined with cookies")

	v := &Verifier{
		Keys:     map[string]*mldsa.PublicKey{"mldsa-2026-12": sk.PublicKey()},
		Audience: "https://api.example.com", Now: time.Now, Leeway: 30 * time.Second,
	}
	c, err := v.Verify(tok)
	fmt.Printf("verified: sub=%s scope=%s err=%v\n", c.Sub, c.Scope, err)

	// "alg": "none" attack.
	parts := strings.Split(tok, ".")
	none := b64.EncodeToString([]byte(`{"alg":"none","typ":"JWT","kid":"mldsa-2026-12"}`)) + "." + parts[1] + "."
	_, err = v.Verify(none)
	fmt.Println("alg=none token:", err)

	v.Audience = "https://billing.example.com"
	_, err = v.Verify(tok)
	fmt.Println("token for another API:", err)
}
