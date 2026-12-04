// Use case: cloud / platform engineering — KMS-style envelope encryption with
// key rotation from classical to post-quantum.
//
// Most systems already encrypt secrets, backups or database fields with an
// envelope scheme: a per-object data key (DEK) encrypts the data, and a key
// encryption key (KEK) wraps the DEK. Migrating to post-quantum then means
// rotating the KEK, not re-encrypting terabytes of data.
//
// This example models a key ring whose version 1 is classical
// (DHKEM X25519) and version 2 is hybrid post-quantum (X-Wing):
//
//   - Every blob records the KEK version and KEM ID that wrapped it
//     (crypto agility: you always know what to migrate).
//   - Rewrap moves an old blob to the primary version by re-wrapping only
//     the 32-byte DEK; the data ciphertext stays byte-for-byte identical.
//   - Once nothing references version 1, it can be destroyed.
package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
)

var (
	kdf  = hpke.HKDFSHA256()
	aead = hpke.AES256GCM()
)

type keyVersion struct {
	kem hpke.KEM
	sk  hpke.PrivateKey // in a real KMS this never leaves the HSM
}

// KeyRing is a named KEK with versions. One version is primary.
type KeyRing struct {
	Name     string
	versions map[uint32]*keyVersion
	primary  uint32
}

func NewKeyRing(name string, kem hpke.KEM) (*KeyRing, error) {
	kr := &KeyRing{Name: name, versions: map[uint32]*keyVersion{}}
	return kr, kr.Rotate(kem)
}

// Rotate adds a new version with the given KEM and makes it primary.
func (kr *KeyRing) Rotate(kem hpke.KEM) error {
	sk, err := kem.GenerateKey()
	if err != nil {
		return err
	}
	kr.primary++
	kr.versions[kr.primary] = &keyVersion{kem: kem, sk: sk}
	return nil
}

// Destroy deletes a version. Blobs still wrapped by it become unreadable.
func (kr *KeyRing) Destroy(v uint32) { delete(kr.versions, v) }

// Blob is the stored object. Header fields are in the clear.
type Blob struct {
	KeyVersion uint32
	KEMID      uint16
	WrappedDEK []byte
	Data       []byte // nonce || AES-256-GCM(plaintext), AAD = encryption context
}

func (kr *KeyRing) wrapInfo(v uint32, encCtx string) []byte {
	return binary.BigEndian.AppendUint32([]byte("kms/v1|"+kr.Name+"|"+encCtx+"|"), v)
}

// Encrypt seals plaintext under the primary version. encCtx (e.g. a tenant
// or table name) must be supplied again to decrypt.
func (kr *KeyRing) Encrypt(plaintext []byte, encCtx string) (*Blob, error) {
	dek := make([]byte, 32)
	if _, err := rand.Read(dek); err != nil {
		return nil, err
	}
	g, err := gcm(dek)
	if err != nil {
		return nil, err
	}
	b := &Blob{Data: g.Seal(nil, nil, plaintext, []byte(encCtx))}
	return b, kr.wrap(b, dek, encCtx)
}

func (kr *KeyRing) wrap(b *Blob, dek []byte, encCtx string) error {
	kv := kr.versions[kr.primary]
	w, err := hpke.Seal(kv.sk.PublicKey(), kdf, aead, kr.wrapInfo(kr.primary, encCtx), dek)
	if err != nil {
		return err
	}
	b.KeyVersion, b.KEMID, b.WrappedDEK = kr.primary, kv.kem.ID(), w
	return nil
}

var ErrDestroyed = errors.New("key version destroyed or unknown")

func (kr *KeyRing) unwrap(b *Blob, encCtx string) ([]byte, error) {
	kv, ok := kr.versions[b.KeyVersion]
	if !ok || kv.kem.ID() != b.KEMID {
		return nil, ErrDestroyed
	}
	return hpke.Open(kv.sk, kdf, aead, kr.wrapInfo(b.KeyVersion, encCtx), b.WrappedDEK)
}

func (kr *KeyRing) Decrypt(b *Blob, encCtx string) ([]byte, error) {
	dek, err := kr.unwrap(b, encCtx)
	if err != nil {
		return nil, err
	}
	g, err := gcm(dek)
	if err != nil {
		return nil, err
	}
	return g.Open(nil, nil, b.Data, []byte(encCtx))
}

// Rewrap moves b to the primary version without touching b.Data.
func (kr *KeyRing) Rewrap(b *Blob, encCtx string) error {
	if b.KeyVersion == kr.primary {
		return nil
	}
	dek, err := kr.unwrap(b, encCtx)
	if err != nil {
		return err
	}
	return kr.wrap(b, dek, encCtx)
}

func gcm(dek []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func kemName(id uint16) string {
	switch id {
	case 0x0020:
		return "DHKEM(X25519) classical"
	case 0x647a:
		return "MLKEM768-X25519 (X-Wing)"
	}
	return fmt.Sprintf("0x%04x", id)
}

func main() {
	// 2024: secrets encrypted with a classical KEK.
	kr, err := NewKeyRing("prod/db-credentials", hpke.DHKEM(ecdh.X25519()))
	if err != nil {
		log.Fatal(err)
	}
	const encCtx = "tenant=acme"
	var blobs []*Blob
	for _, s := range []string{"postgres://app:s3cr3t@db/prod", "redis-password-123", "stripe_sk_test_xyz"} {
		b, err := kr.Encrypt([]byte(s), encCtx)
		if err != nil {
			log.Fatal(err)
		}
		blobs = append(blobs, b)
	}
	fmt.Printf("v%d wraps %d secrets with %s\n", blobs[0].KeyVersion, len(blobs), kemName(blobs[0].KEMID))

	// 2026: rotate to a hybrid post-quantum KEK.
	if err := kr.Rotate(hpke.MLKEM768X25519()); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("rotated: primary is now v%d\n", kr.primary)

	// Old blobs still decrypt.
	pt, err := kr.Decrypt(blobs[0], encCtx)
	fmt.Printf("old v1 blob still readable: %v (%q)\n", err == nil, pt)

	// Background job: rewrap everything.
	for _, b := range blobs {
		before := bytes.Clone(b.Data)
		if err := kr.Rewrap(b, encCtx); err != nil {
			log.Fatal(err)
		}
		fmt.Printf("  rewrapped -> v%d %s, wrapped DEK %d bytes, data unchanged: %v\n",
			b.KeyVersion, kemName(b.KEMID), len(b.WrappedDEK), bytes.Equal(before, b.Data))
	}

	// Nothing references v1 anymore: destroy the classical key.
	kr.Destroy(1)
	pt, err = kr.Decrypt(blobs[2], encCtx)
	fmt.Printf("after destroying v1, blobs readable: %v (%q)\n", err == nil, pt)

	_, err = kr.Decrypt(blobs[2], "tenant=other")
	fmt.Println("wrong encryption context:", err)
}
