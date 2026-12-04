package main

import (
	"crypto/mldsa"
	"errors"
	"strings"
	"testing"
	"time"
)

func setup(t *testing.T) (*mldsa.PrivateKey, *Verifier, Claims) {
	t.Helper()
	sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	c := Claims{Iss: "iss", Sub: "sub", Aud: "api", Iat: now.Unix(), Nbf: now.Unix(), Exp: now.Add(time.Minute).Unix()}
	v := &Verifier{Keys: map[string]*mldsa.PublicKey{"k1": sk.PublicKey()}, Audience: "api", Now: time.Now}
	return sk, v, c
}

func TestValid(t *testing.T) {
	sk, v, c := setup(t)
	tok, _ := Issue(sk, "k1", c)
	if _, err := v.Verify(tok); err != nil {
		t.Fatal(err)
	}
}

func TestRejections(t *testing.T) {
	sk, v, c := setup(t)
	tok, _ := Issue(sk, "k1", c)
	parts := strings.Split(tok, ".")

	cases := map[string]struct {
		token string
		want  error
	}{
		"alg none":   {b64.EncodeToString([]byte(`{"alg":"none","kid":"k1"}`)) + "." + parts[1] + ".", ErrAlg},
		"alg EdDSA":  {b64.EncodeToString([]byte(`{"alg":"EdDSA","kid":"k1"}`)) + "." + parts[1] + "." + parts[2], ErrAlg},
		"bad kid":    {mustIssue(t, sk, "k2", c), ErrKid},
		"two parts":  {parts[0] + "." + parts[1], ErrMalformed},
		"edited sub": {parts[0] + "." + b64.EncodeToString([]byte(`{"sub":"admin","aud":"api","exp":9999999999}`)) + "." + parts[2], ErrSignature},
	}
	for name, tc := range cases {
		if _, err := v.Verify(tc.token); !errors.Is(err, tc.want) {
			t.Errorf("%s: want %v, got %v", name, tc.want, err)
		}
	}
}

func TestExpiryAndAudience(t *testing.T) {
	sk, v, c := setup(t)
	tok, _ := Issue(sk, "k1", c)

	v.Now = func() time.Time { return time.Now().Add(time.Hour) }
	if _, err := v.Verify(tok); !errors.Is(err, ErrExpired) {
		t.Errorf("expired: %v", err)
	}
	v.Now = time.Now
	v.Audience = "other"
	if _, err := v.Verify(tok); !errors.Is(err, ErrAudience) {
		t.Errorf("audience: %v", err)
	}

	c.Exp = 0
	noExp, _ := Issue(sk, "k1", c)
	v.Audience = "api"
	if _, err := v.Verify(noExp); !errors.Is(err, ErrExpired) {
		t.Errorf("missing exp: %v", err)
	}
}

func mustIssue(t *testing.T, sk *mldsa.PrivateKey, kid string, c Claims) string {
	t.Helper()
	tok, err := Issue(sk, kid, c)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}
