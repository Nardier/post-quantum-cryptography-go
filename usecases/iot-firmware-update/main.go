// Use case: IoT, automotive and medical devices — signed firmware updates.
//
// Devices often stay in the field for 10 to 20 years and ship with a public
// key burned into ROM. That key must still be trustworthy when a quantum
// computer exists. SLH-DSA (FIPS 205) is a good fit:
//
//   - Its security rests only on hash functions, the most conservative
//     assumption available.
//   - The public key is 32 bytes, so it fits in tiny ROM / eFuse budgets.
//   - Signing is slow, but it happens once per release on a build server.
//   - Verification is fast enough for microcontrollers.
//
// NSA's CNSA 2.0 asks for post-quantum software/firmware signing first,
// ahead of most other uses.
//
// The device checks the manifest signature, the device model, anti-rollback
// (version must increase) and the image digest before installing.
package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha512"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/cloudflare/circl/sign/slhdsa"
)

// SHA2-128s: small signature (7,856 bytes), slow signing, fast verification.
const scheme = slhdsa.SHA2_128s

var sigContext = []byte("iot/v1/firmware-manifest")

type Manifest struct {
	Model    string   `json:"model"`
	Version  uint32   `json:"version"` // monotonically increasing
	Size     int      `json:"size"`
	SHA512   [64]byte `json:"sha512"`
	Released string   `json:"released"`
}

type Update struct {
	Manifest  []byte // JSON
	Signature []byte
	Image     []byte
}

// Vendor signs releases on the build server (HSM in production).
type Vendor struct {
	priv slhdsa.PrivateKey
	Pub  []byte // burned into device ROM
}

func NewVendor() (*Vendor, error) {
	pub, priv, err := slhdsa.GenerateKey(rand.Reader, scheme)
	if err != nil {
		return nil, err
	}
	pb, err := pub.MarshalBinary()
	if err != nil {
		return nil, err
	}
	return &Vendor{priv: priv, Pub: pb}, nil
}

func (v *Vendor) Release(model string, version uint32, image []byte) (*Update, error) {
	m := Manifest{Model: model, Version: version, Size: len(image), SHA512: sha512.Sum512(image),
		Released: time.Now().UTC().Format(time.DateOnly)}
	mb, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	sig, err := slhdsa.SignRandomized(&v.priv, rand.Reader, slhdsa.NewMessage(mb), sigContext)
	if err != nil {
		return nil, err
	}
	return &Update{Manifest: mb, Signature: sig, Image: image}, nil
}

// Device is the constrained device in the field.
type Device struct {
	Model          string
	CurrentVersion uint32
	rootKey        slhdsa.PublicKey
}

func NewDevice(model string, version uint32, romKey []byte) (*Device, error) {
	var pk slhdsa.PublicKey
	pk.ID = scheme
	if err := pk.UnmarshalBinary(romKey); err != nil {
		return nil, err
	}
	return &Device{Model: model, CurrentVersion: version, rootKey: pk}, nil
}

var (
	ErrSignature = errors.New("manifest signature invalid")
	ErrModel     = errors.New("firmware built for another model")
	ErrRollback  = errors.New("rollback to an older or equal version refused")
	ErrDigest    = errors.New("image digest mismatch")
)

// Install verifies everything before touching flash.
func (d *Device) Install(u *Update) error {
	if !slhdsa.Verify(&d.rootKey, slhdsa.NewMessage(u.Manifest), u.Signature, sigContext) {
		return ErrSignature
	}
	var m Manifest
	if err := json.Unmarshal(u.Manifest, &m); err != nil {
		return err
	}
	if m.Model != d.Model {
		return ErrModel
	}
	if m.Version <= d.CurrentVersion {
		return ErrRollback
	}
	if digest := sha512.Sum512(u.Image); len(u.Image) != m.Size || !bytes.Equal(digest[:], m.SHA512[:]) {
		return ErrDigest
	}
	d.CurrentVersion = m.Version // then write to flash and reboot
	return nil
}

func main() {
	vendor, err := NewVendor()
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("vendor root key burned into ROM: %d bytes\n", len(vendor.Pub))

	dev, err := NewDevice("insulin-pump-x2", 7, vendor.Pub)
	if err != nil {
		log.Fatal(err)
	}

	image := bytes.Repeat([]byte{0xEA}, 256*1024) // 256 KiB firmware image
	start := time.Now()
	upd, err := vendor.Release("insulin-pump-x2", 8, image)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("release signed in %s, signature %d bytes\n", time.Since(start).Round(time.Millisecond), len(upd.Signature))

	start = time.Now()
	err = dev.Install(upd)
	fmt.Printf("device install v8: err=%v, verify took %s\n", err, time.Since(start).Round(time.Microsecond))

	old, _ := vendor.Release("insulin-pump-x2", 6, image)
	fmt.Println("downgrade to v6:", dev.Install(old))

	evil, _ := vendor.Release("insulin-pump-x2", 9, image)
	evil.Image[1000] ^= 0xFF
	fmt.Println("tampered image:", dev.Install(evil))
}
