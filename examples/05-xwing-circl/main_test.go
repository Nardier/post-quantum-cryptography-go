package main

import (
	"bytes"
	"crypto/rand"
	"testing"

	"github.com/cloudflare/circl/kem/xwing"
)

func TestRoundTrip(t *testing.T) {
	sk, pk, err := xwing.GenerateKeyPairPacked(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ss, ct, err := xwing.Encapsulate(pk, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ss, xwing.Decapsulate(ct, sk)) {
		t.Fatal("shared secrets differ")
	}
}

func TestInterop(t *testing.T) {
	sk, pk, _ := xwing.GenerateKeyPairPacked(rand.Reader)
	if err := InteropWithStdlib(sk, pk); err != nil {
		t.Fatal(err)
	}
}
