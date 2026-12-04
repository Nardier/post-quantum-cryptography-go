// Example 03: ML-DSA signatures (FIPS 204, formerly Dilithium) with
// crypto/mldsa (Go 1.27+).
package main

import (
	"bytes"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"fmt"
	"log"
)

// The context string (up to 255 bytes) provides domain separation: a
// signature made for "orders" does not verify as an "invoices" signature,
// even with the same key.
var opts = &mldsa.Options{Context: "pqc-go/example-03/orders"}

// Compile-time check: the private key is a crypto.Signer, so it works with
// crypto/x509, crypto/tls and any code that accepts that interface.
var _ crypto.Signer = (*mldsa.PrivateKey)(nil)

func main() {
	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		sk, err := mldsa.GenerateKey(params)
		if err != nil {
			log.Fatal(err)
		}
		sig, err := sk.Sign(rand.Reader, []byte("x"), opts)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("%-9s public key %4d bytes, signature %4d bytes, private seed %d bytes\n",
			params, len(sk.PublicKey().Bytes()), len(sig), len(sk.Bytes()))
	}
	fmt.Println()

	// Full flow with ML-DSA-65, the general-purpose parameter set.
	params := mldsa.MLDSA65()
	sk, err := mldsa.GenerateKey(params)
	if err != nil {
		log.Fatal(err)
	}
	msg := []byte(`{"order":42,"amount":"199.90"}`)

	// Sign is "hedged": it mixes in internal randomness. The io.Reader is
	// ignored; rand.Reader is passed only by crypto.Signer convention.
	sig, err := sk.Sign(rand.Reader, msg, opts)
	if err != nil {
		log.Fatal(err)
	}

	// The verifier only receives the public key bytes.
	pk, err := mldsa.NewPublicKey(params, sk.PublicKey().Bytes())
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("signature valid:", mldsa.Verify(pk, msg, sig, opts) == nil)

	err = mldsa.Verify(pk, []byte(`{"order":42,"amount":"1.90"}`), sig, opts)
	fmt.Println("modified message rejected:", err != nil)

	err = mldsa.Verify(pk, msg, sig, &mldsa.Options{Context: "pqc-go/example-03/invoices"})
	fmt.Println("different context rejected:", err != nil)

	// The private key is stored as a 32-byte seed.
	seed := sk.Bytes()
	sk2, err := mldsa.NewPrivateKey(params, seed)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("key restored from seed:", sk2.Equal(sk))

	// Deterministic signing: same message, same signature. Useful for tests
	// and known-answer vectors; prefer Sign in production.
	d1, _ := sk.SignDeterministic(msg, opts)
	d2, _ := sk2.SignDeterministic(msg, opts)
	fmt.Println("deterministic signatures match:", bytes.Equal(d1, d2))
}
