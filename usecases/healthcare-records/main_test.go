package main

import (
	"bytes"
	"errors"
	"testing"
)

func parties(t *testing.T, ids ...string) []*Party {
	t.Helper()
	var out []*Party
	for _, id := range ids {
		p, err := NewParty(id)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, p)
	}
	return out
}

func TestAllRecipientsRead(t *testing.T) {
	ps := parties(t, "a", "b", "c")
	rcpt := map[string][]byte{}
	for _, p := range ps {
		rcpt[p.ID] = p.Public()
	}
	want := []byte("record")
	er, err := Encrypt("r1", "p1", want, rcpt)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range ps {
		got, err := er.Decrypt(p)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s: %v", p.ID, err)
		}
	}
}

func TestOutsiderCannotRead(t *testing.T) {
	ps := parties(t, "a", "x")
	er, _ := Encrypt("r1", "p1", []byte("r"), map[string][]byte{"a": ps[0].Public()})
	if _, err := er.Decrypt(ps[1]); !errors.Is(err, ErrNoAccess) {
		t.Fatalf("want ErrNoAccess, got %v", err)
	}
	// Even if the outsider copies someone else's wrapped key under its own ID.
	er.WrappedKeys["x"] = er.WrappedKeys["a"]
	if _, err := er.Decrypt(ps[1]); err == nil {
		t.Fatal("outsider read the record with a copied wrapped key")
	}
}

func TestGrantAndRevoke(t *testing.T) {
	ps := parties(t, "a", "b", "c")
	er, _ := Encrypt("r1", "p1", []byte("r"), map[string][]byte{"a": ps[0].Public(), "b": ps[1].Public()})
	if err := er.Grant(ps[0], "c", ps[2].Public()); err != nil {
		t.Fatal(err)
	}
	if _, err := er.Decrypt(ps[2]); err != nil {
		t.Fatalf("granted party cannot read: %v", err)
	}
	er2, err := er.Revoke(ps[0], "b", map[string][]byte{"a": ps[0].Public(), "b": ps[1].Public(), "c": ps[2].Public()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := er2.Decrypt(ps[1]); err == nil {
		t.Fatal("revoked party can still read the new version")
	}
	if _, err := er2.Decrypt(ps[2]); err != nil {
		t.Fatalf("remaining party lost access: %v", err)
	}
}

func TestMetadataBound(t *testing.T) {
	ps := parties(t, "a")
	er, _ := Encrypt("r1", "p1", []byte("r"), map[string][]byte{"a": ps[0].Public()})
	er.PatientID = "p2" // relabel the record to another patient
	if _, err := er.Decrypt(ps[0]); err == nil {
		t.Fatal("relabeled record decrypted")
	}
}
