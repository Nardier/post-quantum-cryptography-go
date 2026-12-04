package main

import (
	"crypto/rand"
	"testing"

	"github.com/cloudflare/circl/sign/slhdsa"
)

func TestSignAndVerify(t *testing.T) {
	// Only "f" variants, so the test runs quickly.
	for _, id := range []slhdsa.ID{slhdsa.SHA2_128f, slhdsa.SHAKE_128f} {
		t.Run(id.String(), func(t *testing.T) {
			if _, _, err := SignAndVerify(id, []byte("msg")); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestWrongContextFails(t *testing.T) {
	pub, priv, _ := slhdsa.GenerateKey(rand.Reader, slhdsa.SHA2_128f)
	m := slhdsa.NewMessage([]byte("msg"))
	sig, err := slhdsa.SignRandomized(&priv, rand.Reader, m, ctx)
	if err != nil {
		t.Fatal(err)
	}
	if slhdsa.Verify(&pub, m, sig, []byte("other-context")) {
		t.Fatal("wrong context accepted")
	}
}
