package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"errors"
	"testing"
)

func TestRotationLifecycle(t *testing.T) {
	kr, err := NewKeyRing("k", hpke.DHKEM(ecdh.X25519()))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := kr.Encrypt([]byte("secret"), "ctx")
	if b.KEMID != 0x0020 {
		t.Fatalf("kem %x", b.KEMID)
	}
	if err := kr.Rotate(hpke.MLKEM768X25519()); err != nil {
		t.Fatal(err)
	}
	data := bytes.Clone(b.Data)
	if err := kr.Rewrap(b, "ctx"); err != nil {
		t.Fatal(err)
	}
	if b.KeyVersion != 2 || b.KEMID != 0x647a || !bytes.Equal(data, b.Data) {
		t.Fatalf("bad rewrap: v%d kem %x", b.KeyVersion, b.KEMID)
	}
	kr.Destroy(1)
	got, err := kr.Decrypt(b, "ctx")
	if err != nil || string(got) != "secret" {
		t.Fatalf("decrypt after destroy: %v", err)
	}
}

func TestDestroyedVersionUnreadable(t *testing.T) {
	kr, _ := NewKeyRing("k", hpke.DHKEM(ecdh.X25519()))
	b, _ := kr.Encrypt([]byte("s"), "ctx")
	_ = kr.Rotate(hpke.MLKEM768X25519())
	kr.Destroy(1) // destroyed before rewrapping: data is lost (crypto-shredding)
	if _, err := kr.Decrypt(b, "ctx"); !errors.Is(err, ErrDestroyed) {
		t.Fatalf("want ErrDestroyed, got %v", err)
	}
}

func TestEncryptionContextBound(t *testing.T) {
	kr, _ := NewKeyRing("k", hpke.MLKEM768X25519())
	b, _ := kr.Encrypt([]byte("s"), "tenant=a")
	if _, err := kr.Decrypt(b, "tenant=b"); err == nil {
		t.Fatal("blob decrypted under another tenant's context")
	}
}

func TestHeaderTampering(t *testing.T) {
	kr, _ := NewKeyRing("k", hpke.DHKEM(ecdh.X25519()))
	b, _ := kr.Encrypt([]byte("s"), "ctx")
	_ = kr.Rotate(hpke.MLKEM768X25519())
	b.KeyVersion = 2 // claim the new version without rewrapping
	if _, err := kr.Decrypt(b, "ctx"); err == nil {
		t.Fatal("tampered header accepted")
	}
}
