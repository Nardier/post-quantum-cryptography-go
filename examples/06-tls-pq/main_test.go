package main

import (
	"crypto/tls"
	"crypto/x509"
	"testing"
)

func TestDefaultIsHybrid(t *testing.T) {
	cert, leaf, err := NewMLDSACert()
	if err != nil {
		t.Fatal(err)
	}
	r, err := Handshake(cert, leaf, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r.CurveID != tls.X25519MLKEM768 {
		t.Errorf("default negotiated %s, want X25519MLKEM768", r.CurveID)
	}
	if r.PeerKey != x509.MLDSA {
		t.Errorf("certificate key %s, want ML-DSA", r.PeerKey)
	}
	if r.Version != tls.VersionTLS13 {
		t.Errorf("version %x", r.Version)
	}
	if r.Plaintext == "" {
		t.Error("no application data")
	}
}

func TestEveryHybridGroup(t *testing.T) {
	cert, leaf, _ := NewMLDSACert()
	for _, id := range []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024} {
		r, err := Handshake(cert, leaf, []tls.CurveID{id})
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		if r.CurveID != id {
			t.Errorf("requested %s, negotiated %s", id, r.CurveID)
		}
	}
}
