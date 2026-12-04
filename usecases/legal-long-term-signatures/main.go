// Use case: government, legal and notary services — long-term document
// signatures with a post-quantum timestamp.
//
// Contracts, deeds and court records must remain verifiable for decades,
// long after the signer's key has expired or been revoked. The standard
// answer is a trusted timestamp: a timestamp authority (TSA) countersigns
// the signature, proving it existed at a given time. Validation then asks
// "was the signer's key valid at the timestamp?" instead of "is it valid now?".
//
//   - Signer: ML-DSA-65 over a SHA-512 digest of the document plus signing
//     attributes (signer, time, policy).
//   - TSA: SLH-DSA-SHA2-128s countersignature. Hash-based, so the archive
//     anchor does not depend on lattice assumptions.
//   - Validation: both signatures, document digest, and the signer key's
//     validity window and revocation time against the TSA time.
package main

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/cloudflare/circl/sign/slhdsa"
)

var (
	signerCtx = &mldsa.Options{Context: "legal/v1/document-signature"}
	tsaCtx    = []byte("legal/v1/timestamp")
)

const tsaScheme = slhdsa.SHA2_128s

type SignedAttrs struct {
	DocSHA512 [64]byte  `json:"doc_sha512"`
	DocName   string    `json:"doc_name"`
	Signer    string    `json:"signer"`
	ClaimedAt time.Time `json:"claimed_at"` // signer's own clock: not trusted
	Policy    string    `json:"policy"`
}

type Timestamp struct {
	SigSHA512 [64]byte  `json:"sig_sha512"` // digest of the signer's signature
	Time      time.Time `json:"time"`
	Serial    uint64    `json:"serial"`
}

// Evidence is what gets archived next to the document.
type Evidence struct {
	Attrs     []byte
	Signature []byte
	TSToken   []byte // JSON Timestamp
	TSSig     []byte
}

// SignerKey is the signer's key plus what a certificate would say about it.
type SignerKey struct {
	ID        string
	key       *mldsa.PrivateKey
	NotBefore time.Time
	NotAfter  time.Time
	RevokedAt time.Time // zero if never revoked
}

func NewSigner(id string, validFor time.Duration) (*SignerKey, error) {
	k, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, err
	}
	now := time.Now()
	return &SignerKey{ID: id, key: k, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(validFor)}, nil
}

func (s *SignerKey) Sign(name string, doc []byte) (*Evidence, error) {
	a, err := json.Marshal(SignedAttrs{
		DocSHA512: sha512.Sum512(doc), DocName: name, Signer: s.ID,
		ClaimedAt: time.Now().UTC(), Policy: "advanced-electronic-signature/v1",
	})
	if err != nil {
		return nil, err
	}
	sig, err := s.key.Sign(rand.Reader, a, signerCtx)
	if err != nil {
		return nil, err
	}
	return &Evidence{Attrs: a, Signature: sig}, nil
}

// TSA is the timestamp authority.
type TSA struct {
	priv   slhdsa.PrivateKey
	Pub    slhdsa.PublicKey
	serial uint64
	Clock  func() time.Time
}

func NewTSA() (*TSA, error) {
	pub, priv, err := slhdsa.GenerateKey(rand.Reader, tsaScheme)
	if err != nil {
		return nil, err
	}
	return &TSA{priv: priv, Pub: pub, Clock: time.Now}, nil
}

// Stamp countersigns the evidence's signature with the TSA's trusted time.
func (t *TSA) Stamp(e *Evidence) error {
	t.serial++
	tok, err := json.Marshal(Timestamp{SigSHA512: sha512.Sum512(e.Signature), Time: t.Clock().UTC(), Serial: t.serial})
	if err != nil {
		return err
	}
	sig, err := slhdsa.SignRandomized(&t.priv, rand.Reader, slhdsa.NewMessage(tok), tsaCtx)
	if err != nil {
		return err
	}
	e.TSToken, e.TSSig = tok, sig
	return nil
}

var (
	ErrDocument  = errors.New("document does not match signed digest")
	ErrSignature = errors.New("signer signature invalid")
	ErrTimestamp = errors.New("timestamp invalid or not covering this signature")
	ErrKeyState  = errors.New("signer key was not valid at the timestamp")
)

// Validate checks everything. It returns the trusted signing time.
func Validate(doc []byte, e *Evidence, signer *SignerKey, signerPub *mldsa.PublicKey, tsaPub *slhdsa.PublicKey) (time.Time, error) {
	if !slhdsa.Verify(tsaPub, slhdsa.NewMessage(e.TSToken), e.TSSig, tsaCtx) {
		return time.Time{}, ErrTimestamp
	}
	var ts Timestamp
	if err := json.Unmarshal(e.TSToken, &ts); err != nil {
		return time.Time{}, err
	}
	if d := sha512.Sum512(e.Signature); !bytes.Equal(d[:], ts.SigSHA512[:]) {
		return time.Time{}, ErrTimestamp
	}
	if err := mldsa.Verify(signerPub, e.Attrs, e.Signature, signerCtx); err != nil {
		return time.Time{}, ErrSignature
	}
	var a SignedAttrs
	if err := json.Unmarshal(e.Attrs, &a); err != nil {
		return time.Time{}, err
	}
	if d := sha512.Sum512(doc); !bytes.Equal(d[:], a.DocSHA512[:]) {
		return time.Time{}, ErrDocument
	}
	at := ts.Time
	if at.Before(signer.NotBefore) || at.After(signer.NotAfter) ||
		(!signer.RevokedAt.IsZero() && !at.Before(signer.RevokedAt)) {
		return time.Time{}, ErrKeyState
	}
	return at, nil
}

func main() {
	tsa, err := NewTSA()
	if err != nil {
		log.Fatal(err)
	}
	notary, err := NewSigner("notary:office-12:ana-ruiz", 2*365*24*time.Hour)
	if err != nil {
		log.Fatal(err)
	}
	deed := []byte("DEED OF SALE — property registry 48.211 — ...")

	ev, err := notary.Sign("deed-48211.pdf", deed)
	if err != nil {
		log.Fatal(err)
	}
	if err := tsa.Stamp(ev); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("evidence: signer sig %d B (ML-DSA-65), TSA sig %d B (SLH-DSA-SHA2-128s)\n", len(ev.Signature), len(ev.TSSig))

	at, err := Validate(deed, ev, notary, notary.key.PublicKey(), &tsa.Pub)
	fmt.Printf("valid today: %v, signed at %s\n", err == nil, at.Format(time.RFC3339))

	// Years later the notary's key is revoked (e.g. retirement or compromise).
	notary.RevokedAt = time.Now().Add(24 * time.Hour)
	_, err = Validate(deed, ev, notary, notary.key.PublicKey(), &tsa.Pub)
	fmt.Println("after later revocation, still valid (timestamp predates it):", err == nil)

	// A signature made after revocation is rejected even if timestamped.
	tsa.Clock = func() time.Time { return time.Now().Add(48 * time.Hour) }
	late, _ := notary.Sign("deed-48212.pdf", deed)
	_ = tsa.Stamp(late)
	_, err = Validate(deed, late, notary, notary.key.PublicKey(), &tsa.Pub)
	fmt.Println("signature timestamped after revocation:", err)

	_, err = Validate(append(deed, '!'), ev, notary, notary.key.PublicKey(), &tsa.Pub)
	fmt.Println("modified document:", err)
}
