package main

import (
	"errors"
	"testing"
	"time"
)

// One TSA for all tests: SLH-DSA-128s signing is slow.
var testTSA = func() *TSA {
	t, err := NewTSA()
	if err != nil {
		panic(err)
	}
	return t
}()

func signAndStamp(t *testing.T, s *SignerKey, doc []byte, at time.Time) *Evidence {
	t.Helper()
	e, err := s.Sign("doc", doc)
	if err != nil {
		t.Fatal(err)
	}
	testTSA.Clock = func() time.Time { return at }
	if err := testTSA.Stamp(e); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestValidationRules(t *testing.T) {
	s, _ := NewSigner("s", 24*time.Hour)
	doc := []byte("contract")
	e := signAndStamp(t, s, doc, time.Now())
	pub := s.key.PublicKey()

	if _, err := Validate(doc, e, s, pub, &testTSA.Pub); err != nil {
		t.Fatal(err)
	}
	if _, err := Validate([]byte("other"), e, s, pub, &testTSA.Pub); !errors.Is(err, ErrDocument) {
		t.Errorf("document: %v", err)
	}

	// Revocation after the timestamp keeps the signature valid.
	s.RevokedAt = time.Now().Add(time.Hour)
	if _, err := Validate(doc, e, s, pub, &testTSA.Pub); err != nil {
		t.Errorf("revoked later: %v", err)
	}
	// Revocation before the timestamp invalidates it.
	s.RevokedAt = time.Now().Add(-time.Minute)
	if _, err := Validate(doc, e, s, pub, &testTSA.Pub); !errors.Is(err, ErrKeyState) {
		t.Errorf("revoked before: %v", err)
	}
}

func TestExpiredKeyAtTimestamp(t *testing.T) {
	s, _ := NewSigner("s", time.Hour)
	e := signAndStamp(t, s, []byte("d"), time.Now().Add(2*time.Hour))
	if _, err := Validate([]byte("d"), e, s, s.key.PublicKey(), &testTSA.Pub); !errors.Is(err, ErrKeyState) {
		t.Fatalf("want ErrKeyState, got %v", err)
	}
}

func TestTimestampSwap(t *testing.T) {
	s, _ := NewSigner("s", 24*time.Hour)
	e1 := signAndStamp(t, s, []byte("a"), time.Now())
	e2 := signAndStamp(t, s, []byte("b"), time.Now())
	// Reuse the timestamp of e1 on e2.
	e2.TSToken, e2.TSSig = e1.TSToken, e1.TSSig
	if _, err := Validate([]byte("b"), e2, s, s.key.PublicKey(), &testTSA.Pub); !errors.Is(err, ErrTimestamp) {
		t.Fatalf("want ErrTimestamp, got %v", err)
	}
}

func TestWrongSignerKey(t *testing.T) {
	s, _ := NewSigner("s", 24*time.Hour)
	other, _ := NewSigner("o", 24*time.Hour)
	e := signAndStamp(t, s, []byte("d"), time.Now())
	if _, err := Validate([]byte("d"), e, s, other.key.PublicKey(), &testTSA.Pub); !errors.Is(err, ErrSignature) {
		t.Fatalf("want ErrSignature, got %v", err)
	}
}
