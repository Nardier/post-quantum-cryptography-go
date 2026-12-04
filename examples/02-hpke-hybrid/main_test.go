package main

import (
	"bytes"
	"crypto/hpke"
	"testing"
)

func TestAllPQSuites(t *testing.T) {
	kems := map[string]hpke.KEM{
		"MLKEM768X25519": hpke.MLKEM768X25519(),
		"MLKEM768":       hpke.MLKEM768(),
		"MLKEM1024":      hpke.MLKEM1024(),
		"MLKEM768P256":   hpke.MLKEM768P256(),
		"MLKEM1024P384":  hpke.MLKEM1024P384(),
	}
	for name, k := range kems {
		t.Run(name, func(t *testing.T) {
			s := Suite{KEM: k, KDF: hpke.HKDFSHA256(), AEAD: hpke.AES256GCM()}
			sk, err := k.GenerateKey()
			if err != nil {
				t.Fatal(err)
			}
			want := []byte("test " + name)
			ct, err := s.SealTo(sk.PublicKey().Bytes(), want)
			if err != nil {
				t.Fatal(err)
			}
			got, err := s.OpenWith(sk, ct)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("got %q", got)
			}
		})
	}
}

func TestTamperRejected(t *testing.T) {
	s := DefaultSuite()
	sk, _ := s.KEM.GenerateKey()
	ct, _ := s.SealTo(sk.PublicKey().Bytes(), []byte("x"))
	ct[len(ct)-1] ^= 1
	if _, err := s.OpenWith(sk, ct); err == nil {
		t.Fatal("tampered ciphertext accepted")
	}
}

func TestOutOfOrderRejected(t *testing.T) {
	s := DefaultSuite()
	sk, _ := s.KEM.GenerateKey()
	enc, snd, _ := hpke.NewSender(sk.PublicKey(), s.KDF, s.AEAD, info)
	_, _ = snd.Seal(nil, []byte("first"))
	c2, _ := snd.Seal(nil, []byte("second"))

	rcv, _ := hpke.NewRecipient(enc, sk, s.KDF, s.AEAD, info)
	// The nonce depends on the sequence number: opening out of order fails.
	if _, err := rcv.Open(nil, c2); err == nil {
		t.Fatal("out-of-order message accepted")
	}
}
