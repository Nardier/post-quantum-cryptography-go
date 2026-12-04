// Example 05: X-Wing with CIRCL, and interoperability with crypto/hpke.
//
// X-Wing (draft-connolly-cfrg-xwing-kem) is a hybrid ML-KEM-768 + X25519 KEM
// with a 32-byte private key. The standard library exposes it as
// hpke.MLKEM768X25519(). This example uses CIRCL's raw API, which is useful
// when you need the KEM outside HPKE, and shows the keys are interchangeable.
package main

import (
	"bytes"
	"crypto/hpke"
	"crypto/rand"
	"fmt"
	"log"

	"github.com/cloudflare/circl/kem/xwing"
)

func main() {
	// Serialized key pair: private (32-byte seed) and public.
	skBytes, pkBytes, err := xwing.GenerateKeyPairPacked(rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("X-Wing: private key %d bytes, public key %d bytes\n", len(skBytes), len(pkBytes))

	// Raw encapsulation. A nil seed means crypto/rand is used.
	// Note: the (ss, ct) return order follows the draft, not CIRCL's kem API.
	ss, ct, err := xwing.Encapsulate(pkBytes, nil)
	if err != nil {
		log.Fatal(err)
	}
	ss2 := xwing.Decapsulate(ct, skBytes)
	fmt.Printf("ciphertext %d bytes, shared secrets match: %v\n", len(ct), bytes.Equal(ss, ss2))

	if err := InteropWithStdlib(skBytes, pkBytes); err != nil {
		log.Fatal(err)
	}
	fmt.Println("CIRCL keys work with crypto/hpke MLKEM768X25519: true")
}

// InteropWithStdlib encrypts with crypto/hpke to a CIRCL public key and
// decrypts with the CIRCL private key loaded into crypto/hpke.
func InteropWithStdlib(skBytes, pkBytes []byte) error {
	k := hpke.MLKEM768X25519()
	pk, err := k.NewPublicKey(pkBytes)
	if err != nil {
		return fmt.Errorf("CIRCL public key rejected: %w", err)
	}
	sk, err := k.NewPrivateKey(skBytes)
	if err != nil {
		return fmt.Errorf("CIRCL private key rejected: %w", err)
	}
	if !bytes.Equal(sk.PublicKey().Bytes(), pkBytes) {
		return fmt.Errorf("derived public key differs")
	}
	info := []byte("pqc-go/example-05")
	ct, err := hpke.Seal(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), info, []byte("interop"))
	if err != nil {
		return err
	}
	pt, err := hpke.Open(sk, hpke.HKDFSHA256(), hpke.AES256GCM(), info, ct)
	if err != nil {
		return err
	}
	if string(pt) != "interop" {
		return fmt.Errorf("wrong plaintext: %q", pt)
	}
	return nil
}
