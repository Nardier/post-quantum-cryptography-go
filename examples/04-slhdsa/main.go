// Example 04: SLH-DSA signatures (FIPS 205, formerly SPHINCS+) with
// Cloudflare CIRCL.
//
// SLH-DSA relies only on the security of hash functions. It is the
// conservative option: large, slow signatures, but no algebraic structure
// for a future attack to exploit. Good for roots of trust, firmware and
// long-lived signatures.
//
// The Go standard library does not ship SLH-DSA yet, hence CIRCL.
package main

import (
	"crypto"
	"crypto/rand"
	_ "crypto/sha512" // registers SHA-512 for pre-hashing
	"fmt"
	"log"
	"time"

	"github.com/cloudflare/circl/sign/slhdsa"
)

var ctx = []byte("pqc-go/example-04/firmware")

// SignAndVerify signs msg with parameter set id and verifies the signature.
func SignAndVerify(id slhdsa.ID, msg []byte) (sig []byte, pubBytes []byte, err error) {
	pub, priv, err := slhdsa.GenerateKey(rand.Reader, id)
	if err != nil {
		return nil, nil, err
	}
	m := slhdsa.NewMessage(msg)
	sig, err = slhdsa.SignRandomized(&priv, rand.Reader, m, ctx)
	if err != nil {
		return nil, nil, err
	}

	// Simulate the verifier: it only receives the public key bytes.
	pubBytes, err = pub.MarshalBinary()
	if err != nil {
		return nil, nil, err
	}
	var pub2 slhdsa.PublicKey
	pub2.ID = id
	if err := pub2.UnmarshalBinary(pubBytes); err != nil {
		return nil, nil, err
	}
	if !slhdsa.Verify(&pub2, m, sig, ctx) {
		return nil, nil, fmt.Errorf("%s: invalid signature", id)
	}
	return sig, pubBytes, nil
}

func main() {
	msg := []byte("firmware-v2.4.1.bin sha256=…")

	// "s" = small (smaller signature, slow); "f" = fast (larger, quick).
	ids := []slhdsa.ID{slhdsa.SHA2_128s, slhdsa.SHA2_128f, slhdsa.SHAKE_128f, slhdsa.SHA2_256f}
	fmt.Printf("%-22s %8s %10s %12s\n", "parameter set", "public", "signature", "time")
	for _, id := range ids {
		start := time.Now()
		sig, pub, err := SignAndVerify(id, msg)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("%-22s %6d B %8d B %12s\n", id, len(pub), len(sig), time.Since(start).Round(time.Millisecond))
	}

	// Pre-hash mode (HashSLH-DSA): sign a digest so large files never need
	// to be held in memory.
	pub, priv, err := slhdsa.GenerateKey(rand.Reader, slhdsa.SHA2_128f)
	if err != nil {
		log.Fatal(err)
	}
	ph, err := slhdsa.NewPreHashWithHash(crypto.SHA512)
	if err != nil {
		log.Fatal(err)
	}
	for range 1000 {
		_, _ = ph.Write([]byte("large chunk of data "))
	}
	m, err := ph.BuildMessage()
	if err != nil {
		log.Fatal(err)
	}
	sig, err := slhdsa.SignDeterministic(&priv, m, ctx)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("\nSHA-512 pre-hash verified:", slhdsa.Verify(&pub, m, sig, ctx))
}
