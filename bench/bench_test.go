// Side-by-side benchmarks: classical vs post-quantum algorithms.
//
//	go test ./bench -run '^$' -bench . -benchmem
package bench

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"testing"

	"github.com/cloudflare/circl/sign/slhdsa"
)

var msg = []byte("benchmark message about the size of a small JSON payload")

// ---- Key exchange / KEM ----

func BenchmarkX25519_KeyGenAndAgree(b *testing.B) {
	peer, _ := ecdh.X25519().GenerateKey(rand.Reader)
	for b.Loop() {
		k, _ := ecdh.X25519().GenerateKey(rand.Reader)
		_, _ = k.ECDH(peer.PublicKey())
	}
}

func BenchmarkMLKEM768_KeyGen(b *testing.B) {
	for b.Loop() {
		_, _ = mlkem.GenerateKey768()
	}
}

func BenchmarkMLKEM768_Encapsulate(b *testing.B) {
	dk, _ := mlkem.GenerateKey768()
	ek := dk.EncapsulationKey()
	for b.Loop() {
		_, _ = ek.Encapsulate()
	}
}

func BenchmarkMLKEM768_Decapsulate(b *testing.B) {
	dk, _ := mlkem.GenerateKey768()
	_, ct := dk.EncapsulationKey().Encapsulate()
	for b.Loop() {
		_, _ = dk.Decapsulate(ct)
	}
}

// ---- Signatures ----

func BenchmarkEd25519_Sign(b *testing.B) {
	_, sk, _ := ed25519.GenerateKey(rand.Reader)
	for b.Loop() {
		_ = ed25519.Sign(sk, msg)
	}
}

func BenchmarkEd25519_Verify(b *testing.B) {
	pk, sk, _ := ed25519.GenerateKey(rand.Reader)
	sig := ed25519.Sign(sk, msg)
	for b.Loop() {
		_ = ed25519.Verify(pk, msg, sig)
	}
}

func BenchmarkMLDSA65_Sign(b *testing.B) {
	sk, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	for b.Loop() {
		_, _ = sk.Sign(nil, msg, &mldsa.Options{})
	}
}

func BenchmarkMLDSA65_Verify(b *testing.B) {
	sk, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	sig, _ := sk.Sign(nil, msg, &mldsa.Options{})
	for b.Loop() {
		_ = mldsa.Verify(sk.PublicKey(), msg, sig, &mldsa.Options{})
	}
}

func BenchmarkSLHDSA_SHA2_128f_Sign(b *testing.B) {
	_, sk, _ := slhdsa.GenerateKey(rand.Reader, slhdsa.SHA2_128f)
	m := slhdsa.NewMessage(msg)
	for b.Loop() {
		_, _ = slhdsa.SignRandomized(&sk, rand.Reader, m, nil)
	}
}

func BenchmarkSLHDSA_SHA2_128f_Verify(b *testing.B) {
	pk, sk, _ := slhdsa.GenerateKey(rand.Reader, slhdsa.SHA2_128f)
	m := slhdsa.NewMessage(msg)
	sig, _ := slhdsa.SignRandomized(&sk, rand.Reader, m, nil)
	for b.Loop() {
		_ = slhdsa.Verify(&pk, m, sig, nil)
	}
}
