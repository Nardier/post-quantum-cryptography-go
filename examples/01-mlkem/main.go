// Example 01: ML-KEM (FIPS 203, formerly Kyber) with the standard library.
//
// Walks through the full KEM lifecycle: the recipient generates a key pair,
// the sender encapsulates a shared secret to the public key, and the
// recipient decapsulates the same secret with the private key. The secret
// is then turned into an AES-256-GCM key with HKDF (the KEM + DEM pattern).
//
// For production, prefer HPKE (example 02), which standardizes this
// composition (RFC 9180).
package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/sha256"
	"errors"
	"fmt"
	"log"
)

// hkdfInfo binds the derived key to this specific use of the shared secret.
const hkdfInfo = "pqc-go/example-01/aes-256-gcm"

// Seal encrypts plaintext to the owner of ekBytes (a serialized ML-KEM-768
// encapsulation key). Output format: KEM ciphertext || AEAD output.
func Seal(ekBytes, plaintext []byte) ([]byte, error) {
	ek, err := mlkem.NewEncapsulationKey768(ekBytes)
	if err != nil {
		return nil, fmt.Errorf("invalid encapsulation key: %w", err)
	}
	shared, kemCT := ek.Encapsulate()

	aead, err := newAEAD(shared)
	if err != nil {
		return nil, err
	}
	// NewGCMWithRandomNonce prepends a random nonce to the output.
	// The KEM ciphertext is passed as AAD to bind both halves together.
	sealed := aead.Seal(nil, nil, plaintext, kemCT)
	return append(kemCT, sealed...), nil
}

// Open decrypts a message produced by Seal.
func Open(dk *mlkem.DecapsulationKey768, msg []byte) ([]byte, error) {
	if len(msg) < mlkem.CiphertextSize768 {
		return nil, errors.New("message too short")
	}
	kemCT, sealed := msg[:mlkem.CiphertextSize768], msg[mlkem.CiphertextSize768:]

	// Decapsulate only fails on a wrong length. A tampered ciphertext yields
	// a different pseudorandom secret ("implicit rejection", FIPS 203), so
	// the AEAD is what actually detects tampering.
	shared, err := dk.Decapsulate(kemCT)
	if err != nil {
		return nil, err
	}
	aead, err := newAEAD(shared)
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, nil, sealed, kemCT)
}

func newAEAD(shared []byte) (cipher.AEAD, error) {
	key, err := hkdf.Key(sha256.New, shared, nil, hkdfInfo, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func main() {
	// 1. The recipient generates a key pair.
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		log.Fatal(err)
	}
	ekBytes := dk.EncapsulationKey().Bytes()
	fmt.Printf("encapsulation key (public): %d bytes\n", len(ekBytes))

	// 2. Raw encapsulation, to see the mechanism.
	ek, err := mlkem.NewEncapsulationKey768(ekBytes)
	if err != nil {
		log.Fatal(err)
	}
	sharedAlice, ct := ek.Encapsulate()
	sharedBob, err := dk.Decapsulate(ct)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("KEM ciphertext: %d bytes\n", len(ct))
	fmt.Printf("shared secrets match: %v (%d bytes)\n", bytes.Equal(sharedAlice, sharedBob), len(sharedBob))

	// 3. Private key storage: Bytes() returns the 64-byte seed (d || z),
	//    the format recommended by FIPS 203.
	seed := dk.Bytes()
	restored, err := mlkem.NewDecapsulationKey768(seed)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("private key seed: %d bytes, restored: %v\n",
		len(seed), bytes.Equal(restored.EncapsulationKey().Bytes(), ekBytes))

	// 4. KEM + DEM: encrypt a real message.
	msg, err := Seal(ekBytes, []byte("secret protected against quantum computers"))
	if err != nil {
		log.Fatal(err)
	}
	plain, err := Open(restored, msg)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("encrypted message: %d bytes -> %q\n", len(msg), plain)

	// 5. Tampering: flip one bit of the KEM ciphertext.
	msg[10] ^= 0x01
	if _, err := Open(restored, msg); err != nil {
		fmt.Println("tampered ciphertext rejected:", err)
	}
}
