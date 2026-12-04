// Example 07: Ed25519 + ML-DSA-65 dual signature (educational).
//
// During the transition some systems require a signature to stay valid even
// if the new algorithm turns out to have an unknown flaw. The idea is to sign
// with both and only accept when BOTH verify.
//
// This wire format is specific to this example and does not interoperate
// with anything. For a standardized format, follow the IETF LAMPS composite
// signatures work (draft-ietf-lamps-pq-composite-sigs), which defines OIDs
// and encodings for X.509.
package main

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
)

// The domain label goes into both signatures so neither half can be reused
// on its own in another protocol.
const domain = "pqc-go/example-07/v1"

type PrivateKey struct {
	ed ed25519.PrivateKey
	ml *mldsa.PrivateKey
}

type PublicKey struct {
	Ed ed25519.PublicKey
	ML *mldsa.PublicKey
}

func GenerateKey() (*PrivateKey, error) {
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	ml, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, err
	}
	return &PrivateKey{ed: ed, ml: ml}, nil
}

func (k *PrivateKey) Public() *PublicKey {
	return &PublicKey{Ed: k.ed.Public().(ed25519.PublicKey), ML: k.ml.PublicKey()}
}

// Sign returns len(ed)||ed||ml. Both signatures cover the same message with
// the same domain label.
func (k *PrivateKey) Sign(msg []byte) ([]byte, error) {
	edSig, err := k.ed.Sign(nil, msg, &ed25519.Options{Context: domain})
	if err != nil {
		return nil, err
	}
	mlSig, err := k.ml.Sign(rand.Reader, msg, &mldsa.Options{Context: domain})
	if err != nil {
		return nil, err
	}
	out := binary.BigEndian.AppendUint16(nil, uint16(len(edSig)))
	out = append(out, edSig...)
	return append(out, mlSig...), nil
}

// Verify accepts only when both signatures are valid.
func (p *PublicKey) Verify(msg, sig []byte) error {
	if len(sig) < 2 {
		return errors.New("signature too short")
	}
	n := int(binary.BigEndian.Uint16(sig))
	if n != ed25519.SignatureSize || len(sig) != 2+n+mldsa.MLDSA65SignatureSize {
		return errors.New("invalid signature length")
	}
	edSig, mlSig := sig[2:2+n], sig[2+n:]

	edErr := ed25519.VerifyWithOptions(p.Ed, msg, edSig, &ed25519.Options{Context: domain})
	mlErr := mldsa.Verify(p.ML, msg, mlSig, &mldsa.Options{Context: domain})
	return errors.Join(edErr, mlErr)
}

func main() {
	sk, err := GenerateKey()
	if err != nil {
		log.Fatal(err)
	}
	pk := sk.Public()
	msg := []byte("contract #2026-1204")

	sig, err := sk.Sign(msg)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("dual signature: %d bytes (Ed25519 64 + ML-DSA-65 %d + 2-byte header)\n",
		len(sig), mldsa.MLDSA65SignatureSize)
	fmt.Println("valid:", pk.Verify(msg, sig) == nil)

	// Breaking just the classical half already invalidates the whole.
	bad := append([]byte(nil), sig...)
	bad[5] ^= 1
	fmt.Println("tampered Ed25519 half:", pk.Verify(msg, bad))

	bad = append([]byte(nil), sig...)
	bad[len(bad)-10] ^= 1
	fmt.Println("tampered ML-DSA half:", pk.Verify(msg, bad))
}
