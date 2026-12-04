package main

import (
	"bytes"
	"errors"
	"testing"
)

// One vendor for all tests: SLH-DSA-128s key generation and signing are slow.
var testVendor = func() *Vendor {
	v, err := NewVendor()
	if err != nil {
		panic(err)
	}
	return v
}()

var img = bytes.Repeat([]byte{1}, 4096)

func device(t *testing.T) *Device {
	t.Helper()
	d, err := NewDevice("m1", 1, testVendor.Pub)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestInstall(t *testing.T) {
	u, err := testVendor.Release("m1", 2, img)
	if err != nil {
		t.Fatal(err)
	}
	d := device(t)
	if err := d.Install(u); err != nil {
		t.Fatal(err)
	}
	if d.CurrentVersion != 2 {
		t.Fatalf("version %d", d.CurrentVersion)
	}
	// Replaying the same update is now a rollback.
	if err := d.Install(u); !errors.Is(err, ErrRollback) {
		t.Fatalf("want ErrRollback, got %v", err)
	}
}

func TestRejections(t *testing.T) {
	u, _ := testVendor.Release("m1", 5, img)

	wrongModel, _ := testVendor.Release("m2", 5, img)
	if err := device(t).Install(wrongModel); !errors.Is(err, ErrModel) {
		t.Errorf("model: %v", err)
	}

	badImg := *u
	badImg.Image = append([]byte{}, u.Image...)
	badImg.Image[0] ^= 1
	if err := device(t).Install(&badImg); !errors.Is(err, ErrDigest) {
		t.Errorf("digest: %v", err)
	}

	badManifest := *u
	badManifest.Manifest = bytes.Replace(u.Manifest, []byte(`"version":5`), []byte(`"version":6`), 1)
	if err := device(t).Install(&badManifest); !errors.Is(err, ErrSignature) {
		t.Errorf("manifest: %v", err)
	}

	other, _ := NewVendor()
	forged, _ := other.Release("m1", 5, img)
	if err := device(t).Install(forged); !errors.Is(err, ErrSignature) {
		t.Errorf("foreign vendor: %v", err)
	}
}
