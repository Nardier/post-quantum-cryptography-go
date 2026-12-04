package main

import (
	"crypto/mldsa"
	"crypto/rand"
	"testing"
)

func TestSignVerifyAllParams(t *testing.T) {
	for _, p := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		t.Run(p.String(), func(t *testing.T) {
			sk, err := mldsa.GenerateKey(p)
			if err != nil {
				t.Fatal(err)
			}
			msg := []byte("message")
			sig, err := sk.Sign(rand.Reader, msg, opts)
			if err != nil {
				t.Fatal(err)
			}
			if len(sig) != p.SignatureSize() {
				t.Errorf("size %d, want %d", len(sig), p.SignatureSize())
			}
			if err := mldsa.Verify(sk.PublicKey(), msg, sig, opts); err != nil {
				t.Fatal(err)
			}
			sig[0] ^= 1
			if mldsa.Verify(sk.PublicKey(), msg, sig, opts) == nil {
				t.Fatal("tampered signature accepted")
			}
		})
	}
}

func TestWrongParamsOnDecode(t *testing.T) {
	sk, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	if _, err := mldsa.NewPublicKey(mldsa.MLDSA44(), sk.PublicKey().Bytes()); err == nil {
		t.Fatal("ML-DSA-65 key accepted as ML-DSA-44")
	}
}
