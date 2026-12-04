package main

import (
	"bytes"
	"crypto/mlkem"
	"testing"
)

func TestSealOpen(t *testing.T) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	want := []byte("hello, post-quantum world")
	msg, err := Seal(dk.EncapsulationKey().Bytes(), want)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Open(dk, msg)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestImplicitRejection(t *testing.T) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	ss, ct := dk.EncapsulationKey().Encapsulate()
	ct[0] ^= 0xFF

	// Decapsulate does not report an error: it returns a different secret.
	ss2, err := dk.Decapsulate(ct)
	if err != nil {
		t.Fatalf("Decapsulate should not fail on a tampered ciphertext: %v", err)
	}
	if bytes.Equal(ss, ss2) {
		t.Fatal("secret should differ after tampering")
	}
}

func TestTamperedMessageFails(t *testing.T) {
	dk, _ := mlkem.GenerateKey768()
	msg, _ := Seal(dk.EncapsulationKey().Bytes(), []byte("x"))
	for _, i := range []int{0, mlkem.CiphertextSize768 + 2, len(msg) - 1} {
		m := bytes.Clone(msg)
		m[i] ^= 0x01
		if _, err := Open(dk, m); err == nil {
			t.Errorf("tampered byte %d was accepted", i)
		}
	}
}

func TestWrongKeyFails(t *testing.T) {
	dk1, _ := mlkem.GenerateKey768()
	dk2, _ := mlkem.GenerateKey768()
	msg, _ := Seal(dk1.EncapsulationKey().Bytes(), []byte("x"))
	if _, err := Open(dk2, msg); err == nil {
		t.Fatal("wrong key decrypted the message")
	}
}
