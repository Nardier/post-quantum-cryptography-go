// Use case: healthcare — multi-recipient encryption of patient records.
//
// Medical records must stay confidential for decades, which makes them a
// prime "harvest now, decrypt later" target. This example uses envelope
// encryption:
//
//   - The record is encrypted once with a random 256-bit data key (DEK)
//     using AES-256-GCM.
//   - The DEK is wrapped separately for each authorized party (patient,
//     attending physician, hospital archive) with HPKE X-Wing.
//
// Granting access means wrapping the DEK for one more key; it never requires
// re-encrypting the record. Revoking access rotates the DEK.
//
// The record ID is bound into both the AES-GCM AAD and the HPKE info, so a
// wrapped key copied onto a different record is useless.
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hpke"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
)

var (
	kem  = hpke.MLKEM768X25519()
	kdf  = hpke.HKDFSHA256()
	aead = hpke.AES256GCM()
)

// EncryptedRecord is what the EHR (electronic health record) system stores.
type EncryptedRecord struct {
	RecordID    string
	PatientID   string
	Ciphertext  []byte            // nonce || AES-256-GCM(record)
	WrappedKeys map[string][]byte // recipient ID -> HPKE(DEK)
}

func aad(r *EncryptedRecord) []byte { return []byte("ehr/v1|" + r.RecordID + "|" + r.PatientID) }
func wrapInfo(r *EncryptedRecord, recipient string) []byte {
	return []byte("ehr/v1/dek|" + r.RecordID + "|" + recipient)
}

// Party is anyone who can hold a decryption key.
type Party struct {
	ID  string
	key hpke.PrivateKey
}

func NewParty(id string) (*Party, error) {
	k, err := kem.GenerateKey()
	if err != nil {
		return nil, err
	}
	return &Party{ID: id, key: k}, nil
}

func (p *Party) Public() []byte { return p.key.PublicKey().Bytes() }

func gcm(dek []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// Encrypt creates an encrypted record readable by the given recipients
// (map of recipient ID -> serialized HPKE public key).
func Encrypt(recordID, patientID string, plaintext []byte, recipients map[string][]byte) (*EncryptedRecord, error) {
	dek := make([]byte, 32)
	if _, err := rand.Read(dek); err != nil {
		return nil, err
	}
	r := &EncryptedRecord{RecordID: recordID, PatientID: patientID, WrappedKeys: map[string][]byte{}}
	g, err := gcm(dek)
	if err != nil {
		return nil, err
	}
	r.Ciphertext = g.Seal(nil, nil, plaintext, aad(r))
	for id, pub := range recipients {
		if err := r.wrap(dek, id, pub); err != nil {
			return nil, err
		}
	}
	return r, nil
}

func (r *EncryptedRecord) wrap(dek []byte, id string, pubBytes []byte) error {
	pk, err := kem.NewPublicKey(pubBytes)
	if err != nil {
		return err
	}
	w, err := hpke.Seal(pk, kdf, aead, wrapInfo(r, id), dek)
	if err != nil {
		return err
	}
	r.WrappedKeys[id] = w
	return nil
}

var ErrNoAccess = errors.New("no wrapped key for this party")

func (r *EncryptedRecord) unwrap(p *Party) ([]byte, error) {
	w, ok := r.WrappedKeys[p.ID]
	if !ok {
		return nil, ErrNoAccess
	}
	return hpke.Open(p.key, kdf, aead, wrapInfo(r, p.ID), w)
}

// Decrypt opens the record with p's private key.
func (r *EncryptedRecord) Decrypt(p *Party) ([]byte, error) {
	dek, err := r.unwrap(p)
	if err != nil {
		return nil, err
	}
	g, err := gcm(dek)
	if err != nil {
		return nil, err
	}
	return g.Open(nil, nil, r.Ciphertext, aad(r))
}

// Grant lets an existing reader give access to a new party, without
// re-encrypting the record.
func (r *EncryptedRecord) Grant(granter *Party, newID string, newPub []byte) error {
	dek, err := r.unwrap(granter)
	if err != nil {
		return err
	}
	return r.wrap(dek, newID, newPub)
}

// Revoke removes a party by rotating the DEK and re-encrypting for the
// remaining recipients. The revoked party may still hold an old copy of the
// plaintext; cryptography cannot undo past access.
func (r *EncryptedRecord) Revoke(by *Party, revokedID string, remaining map[string][]byte) (*EncryptedRecord, error) {
	pt, err := r.Decrypt(by)
	if err != nil {
		return nil, err
	}
	delete(remaining, revokedID)
	return Encrypt(r.RecordID, r.PatientID, pt, remaining)
}

func main() {
	patient, _ := NewParty("patient:maria")
	doctor, _ := NewParty("dr:silva")
	archive, _ := NewParty("hospital:archive")
	specialist, _ := NewParty("dr:costa-cardiology")

	record := []byte(`{"diagnosis":"I10 essential hypertension","notes":"start losartan 50mg"}`)
	recipients := map[string][]byte{
		patient.ID: patient.Public(), doctor.ID: doctor.Public(), archive.ID: archive.Public(),
	}
	er, err := Encrypt("rec-2026-000981", "pat-55102", record, recipients)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("record ciphertext: %d bytes, %d wrapped keys of %d bytes each\n",
		len(er.Ciphertext), len(er.WrappedKeys), len(er.WrappedKeys[doctor.ID]))

	for _, p := range []*Party{patient, doctor, archive, specialist} {
		_, err := er.Decrypt(p)
		fmt.Printf("  %-22s can read: %v\n", p.ID, err == nil)
	}

	// Referral: the physician grants access to a specialist.
	if err := er.Grant(doctor, specialist.ID, specialist.Public()); err != nil {
		log.Fatal(err)
	}
	_, err = er.Decrypt(specialist)
	fmt.Println("after referral, specialist can read:", err == nil)

	// Wrapped key moved to another record does not work.
	other, _ := Encrypt("rec-2026-000982", "pat-55102", []byte("other"), map[string][]byte{archive.ID: archive.Public()})
	other.WrappedKeys[specialist.ID] = er.WrappedKeys[specialist.ID]
	_, err = other.Decrypt(specialist)
	fmt.Println("wrapped key copied to another record:", err)
}
