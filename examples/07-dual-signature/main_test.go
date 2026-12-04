package main

import "testing"

func TestDualSignature(t *testing.T) {
	sk, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pk := sk.Public()
	msg := []byte("m")
	sig, err := sk.Sign(msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := pk.Verify(msg, sig); err != nil {
		t.Fatal(err)
	}
	if pk.Verify([]byte("other"), sig) == nil {
		t.Fatal("different message accepted")
	}
	for _, i := range []int{3, len(sig) - 1} {
		bad := append([]byte(nil), sig...)
		bad[i] ^= 1
		if pk.Verify(msg, bad) == nil {
			t.Errorf("tampered byte %d accepted", i)
		}
	}
	if pk.Verify(msg, sig[:len(sig)-1]) == nil {
		t.Error("truncated signature accepted")
	}
}

func TestKeysFromDifferentOwnersFail(t *testing.T) {
	a, _ := GenerateKey()
	b, _ := GenerateKey()
	sig, _ := a.Sign([]byte("m"))
	if b.Public().Verify([]byte("m"), sig) == nil {
		t.Fatal("another owner's key accepted")
	}
}
