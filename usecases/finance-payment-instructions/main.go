// Use case: banking / payments — signed and encrypted payment instructions.
//
// A bank sends payment instructions to a clearing house. Each instruction is:
//
//  1. Signed by the sending bank with ML-DSA-65 (authenticity, non-repudiation).
//  2. Encrypted to the clearing house with HPKE X-Wing (confidentiality that
//     survives "harvest now, decrypt later").
//
// The clearing house decrypts, looks up the sender's public key in a
// participant registry, verifies the signature, and rejects stale or
// replayed instructions.
//
// Sign-then-encrypt pitfalls handled here:
//   - The sender and recipient IDs go into the HPKE info AND the signed
//     payload, so an attacker cannot strip the signature and re-encrypt the
//     instruction under another identity (surreptitious forwarding).
//   - Amounts are decimal strings, never floats.
package main

import (
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"
)

const sigContext = "payments/v1/instruction"

var params = mldsa.MLDSA65()

// Instruction is a simplified credit transfer (inspired by ISO 20022 pacs.008).
type Instruction struct {
	MsgID     string    `json:"msg_id"`
	CreatedAt time.Time `json:"created_at"`
	From      string    `json:"from"` // sending participant ID
	To        string    `json:"to"`   // receiving participant ID
	Debtor    string    `json:"debtor_account"`
	Creditor  string    `json:"creditor_account"`
	Amount    string    `json:"amount"` // decimal string, e.g. "1500.00"
	Currency  string    `json:"currency"`
}

// signedEnvelope is what gets encrypted.
type signedEnvelope struct {
	Payload   []byte `json:"payload"`   // canonical JSON of Instruction
	Signature []byte `json:"signature"` // ML-DSA-65 over Payload
}

// Wire is what travels on the network. From/To are in the clear for routing
// and are cryptographically bound through the HPKE info.
type Wire struct {
	From       string `json:"from"`
	To         string `json:"to"`
	Ciphertext []byte `json:"ciphertext"`
}

func hpkeInfo(from, to string) []byte {
	return []byte("payments/v1/" + from + "->" + to)
}

var suite = struct {
	kem  hpke.KEM
	kdf  hpke.KDF
	aead hpke.AEAD
}{hpke.MLKEM768X25519(), hpke.HKDFSHA256(), hpke.AES256GCM()}

// Bank is a sending participant.
type Bank struct {
	ID  string
	key *mldsa.PrivateKey
}

// Send signs ins and encrypts it to the clearing house public key.
func (b *Bank) Send(ins Instruction, clearingPub []byte) (*Wire, error) {
	ins.From = b.ID
	payload, err := json.Marshal(ins)
	if err != nil {
		return nil, err
	}
	sig, err := b.key.Sign(rand.Reader, payload, &mldsa.Options{Context: sigContext})
	if err != nil {
		return nil, err
	}
	env, err := json.Marshal(signedEnvelope{Payload: payload, Signature: sig})
	if err != nil {
		return nil, err
	}
	pk, err := suite.kem.NewPublicKey(clearingPub)
	if err != nil {
		return nil, err
	}
	ct, err := hpke.Seal(pk, suite.kdf, suite.aead, hpkeInfo(ins.From, ins.To), env)
	if err != nil {
		return nil, err
	}
	return &Wire{From: ins.From, To: ins.To, Ciphertext: ct}, nil
}

// ClearingHouse receives and validates instructions.
type ClearingHouse struct {
	ID       string
	key      hpke.PrivateKey
	registry map[string][]byte // participant ID -> ML-DSA-65 public key
	maxAge   time.Duration
	now      func() time.Time

	mu   sync.Mutex
	seen map[string]bool // msg_id replay cache (use a TTL store in production)
}

var (
	ErrUnknownSender = errors.New("unknown sender")
	ErrBadSignature  = errors.New("invalid signature")
	ErrMismatch      = errors.New("routing header does not match signed payload")
	ErrStale         = errors.New("instruction outside the accepted time window")
	ErrReplay        = errors.New("replayed msg_id")
)

// Receive decrypts, authenticates and checks freshness of an instruction.
func (c *ClearingHouse) Receive(w *Wire) (*Instruction, error) {
	if w.To != c.ID {
		return nil, ErrMismatch
	}
	env, err := hpke.Open(c.key, suite.kdf, suite.aead, hpkeInfo(w.From, w.To), w.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("decrypt: %w", err)
	}
	var se signedEnvelope
	if err := json.Unmarshal(env, &se); err != nil {
		return nil, err
	}
	pubBytes, ok := c.registry[w.From]
	if !ok {
		return nil, ErrUnknownSender
	}
	pub, err := mldsa.NewPublicKey(params, pubBytes)
	if err != nil {
		return nil, err
	}
	if err := mldsa.Verify(pub, se.Payload, se.Signature, &mldsa.Options{Context: sigContext}); err != nil {
		return nil, ErrBadSignature
	}
	var ins Instruction
	if err := json.Unmarshal(se.Payload, &ins); err != nil {
		return nil, err
	}
	if ins.From != w.From || ins.To != w.To {
		return nil, ErrMismatch
	}
	if age := c.now().Sub(ins.CreatedAt); age < -time.Minute || age > c.maxAge {
		return nil, ErrStale
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.seen[ins.MsgID] {
		return nil, ErrReplay
	}
	c.seen[ins.MsgID] = true
	return &ins, nil
}

// Setup creates a clearing house and two registered banks.
func Setup() (*ClearingHouse, []byte, *Bank, *Bank, error) {
	chKey, err := suite.kem.GenerateKey()
	if err != nil {
		return nil, nil, nil, nil, err
	}
	ch := &ClearingHouse{
		ID: "CLEARING", key: chKey, registry: map[string][]byte{},
		maxAge: 5 * time.Minute, now: time.Now, seen: map[string]bool{},
	}
	var banks []*Bank
	for _, id := range []string{"BANK-A", "BANK-B"} {
		k, err := mldsa.GenerateKey(params)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		ch.registry[id] = k.PublicKey().Bytes()
		banks = append(banks, &Bank{ID: id, key: k})
	}
	return ch, chKey.PublicKey().Bytes(), banks[0], banks[1], nil
}

func newMsgID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func main() {
	ch, chPub, bankA, _, err := Setup()
	if err != nil {
		log.Fatal(err)
	}
	ins := Instruction{
		MsgID: newMsgID(), CreatedAt: time.Now().UTC(), To: ch.ID,
		Debtor: "BR00 0001 0002 0003", Creditor: "BR99 0009 0008 0007",
		Amount: "1500.00", Currency: "BRL",
	}
	w, err := bankA.Send(ins, chPub)
	if err != nil {
		log.Fatal(err)
	}
	wire, _ := json.Marshal(w)
	fmt.Printf("instruction on the wire: %d bytes (ML-DSA-65 signature + X-Wing encapsulation)\n", len(wire))

	got, err := ch.Receive(w)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("accepted: %s -> %s %s %s (msg %s)\n", got.Debtor, got.Creditor, got.Amount, got.Currency, got.MsgID)

	_, err = ch.Receive(w)
	fmt.Println("replay:", err)

	forged := *w
	forged.From = "BANK-B"
	_, err = ch.Receive(&forged)
	fmt.Println("sender header swapped:", err)
}
