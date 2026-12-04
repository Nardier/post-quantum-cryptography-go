// Example 02: HPKE (RFC 9180) with a hybrid post-quantum KEM, via crypto/hpke.
//
// MLKEM768X25519 is X-Wing: ML-KEM-768 combined with X25519. If either one
// is broken, the other still protects the secret. Since Go 1.26 this is the
// recommended way to encrypt data to a public key (replacing RSA-OAEP/ECIES).
package main

import (
	"bytes"
	"crypto/hpke"
	"fmt"
	"log"
)

// Suite groups the three components of an HPKE ciphersuite.
// Sender and recipient must use exactly the same one.
type Suite struct {
	KEM  hpke.KEM
	KDF  hpke.KDF
	AEAD hpke.AEAD
}

// DefaultSuite is the recommended choice for new data.
func DefaultSuite() Suite {
	return Suite{
		KEM:  hpke.MLKEM768X25519(),
		KDF:  hpke.HKDFSHA256(),
		AEAD: hpke.ChaCha20Poly1305(),
	}
}

// info identifies the application. Different values derive different keys.
var info = []byte("pqc-go/example-02 v1")

// SealTo encrypts a single message to a serialized public key.
func (s Suite) SealTo(pubBytes, plaintext []byte) ([]byte, error) {
	pk, err := s.KEM.NewPublicKey(pubBytes)
	if err != nil {
		return nil, err
	}
	return hpke.Seal(pk, s.KDF, s.AEAD, info, plaintext)
}

// OpenWith decrypts a message produced by SealTo.
func (s Suite) OpenWith(sk hpke.PrivateKey, ciphertext []byte) ([]byte, error) {
	return hpke.Open(sk, s.KDF, s.AEAD, info, ciphertext)
}

func main() {
	s := DefaultSuite()

	// The recipient generates and publishes a key.
	sk, err := s.KEM.GenerateKey()
	if err != nil {
		log.Fatal(err)
	}
	pubBytes := sk.PublicKey().Bytes()
	privBytes, err := sk.Bytes()
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("KEM 0x%04x: public key %d bytes, private key %d bytes\n",
		s.KEM.ID(), len(pubBytes), len(privBytes))

	// Single-shot mode.
	ct, err := s.SealTo(pubBytes, []byte("single message"))
	if err != nil {
		log.Fatal(err)
	}
	restored, err := s.KEM.NewPrivateKey(privBytes)
	if err != nil {
		log.Fatal(err)
	}
	pt, err := s.OpenWith(restored, ct)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("single-shot: %d encrypted bytes -> %q\n", len(ct), pt)

	// Context mode: one encapsulation, many ordered messages.
	pk, _ := s.KEM.NewPublicKey(pubBytes)
	enc, sender, err := hpke.NewSender(pk, s.KDF, s.AEAD, info)
	if err != nil {
		log.Fatal(err)
	}
	var stream [][]byte
	for i := range 3 {
		c, err := sender.Seal([]byte("header"), fmt.Appendf(nil, "chunk %d", i))
		if err != nil {
			log.Fatal(err)
		}
		stream = append(stream, c)
	}
	fmt.Printf("context: %d-byte enc sent once, %d chunks\n", len(enc), len(stream))

	recipient, err := hpke.NewRecipient(enc, sk, s.KDF, s.AEAD, info)
	if err != nil {
		log.Fatal(err)
	}
	for _, c := range stream {
		p, err := recipient.Open([]byte("header"), c)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("  %s\n", p)
	}

	// Export: both sides derive the same extra secret, useful as a session
	// key for another protocol.
	k1, _ := sender.Export("session-key", 32)
	k2, _ := recipient.Export("session-key", 32)
	fmt.Printf("exported secrets match: %v\n", bytes.Equal(k1, k2))

	// Other post-quantum KEMs in the standard library.
	for _, k := range []hpke.KEM{hpke.MLKEM768(), hpke.MLKEM1024(), hpke.MLKEM768P256(), hpke.MLKEM1024P384()} {
		sk, err := k.GenerateKey()
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("KEM 0x%04x: public key %d bytes\n", k.ID(), len(sk.PublicKey().Bytes()))
	}
}
