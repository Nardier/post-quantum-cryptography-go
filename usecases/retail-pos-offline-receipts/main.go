// Use case: retail — tamper-evident receipts from offline point-of-sale terminals.
//
// A POS terminal keeps selling when the network is down. Each receipt is
// signed with the terminal's ML-DSA-44 key and chained to the previous one
// by hash, forming an append-only log. When the terminal reconnects it
// uploads the batch, and the backend checks that:
//
//   - every receipt is signed by the registered terminal key;
//   - sequence numbers have no gaps (no deleted receipts);
//   - each receipt points to the hash of the previous one (no reordering,
//     no edits, no insertions).
//
// ML-DSA-44 is chosen for its smaller signature (2,420 bytes), which matters
// when receipts are stored for years or printed as QR codes.
package main

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"time"
)

const sigContext = "retail/v1/receipt"

var params = mldsa.MLDSA44()

type Item struct {
	SKU   string `json:"sku"`
	Qty   int    `json:"qty"`
	Cents int64  `json:"unit_cents"` // integer cents, never floats
}

type Receipt struct {
	TerminalID string    `json:"terminal_id"`
	Seq        uint64    `json:"seq"`
	PrevHash   [32]byte  `json:"prev_hash"`
	IssuedAt   time.Time `json:"issued_at"`
	Items      []Item    `json:"items"`
	TotalCents int64     `json:"total_cents"`
}

type SignedReceipt struct {
	Body      []byte `json:"body"` // JSON of Receipt
	Signature []byte `json:"sig"`
}

func (s SignedReceipt) hash() [32]byte {
	h := sha256.New()
	h.Write(s.Body)
	h.Write(s.Signature)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// Terminal is the offline POS device.
type Terminal struct {
	ID   string
	key  *mldsa.PrivateKey
	seq  uint64
	prev [32]byte
	log  []SignedReceipt
}

func NewTerminal(id string) (*Terminal, error) {
	k, err := mldsa.GenerateKey(params)
	if err != nil {
		return nil, err
	}
	return &Terminal{ID: id, key: k}, nil
}

func (t *Terminal) PublicKey() []byte { return t.key.PublicKey().Bytes() }

// Sell issues, signs and chains a new receipt.
func (t *Terminal) Sell(items ...Item) (SignedReceipt, error) {
	var total int64
	for _, it := range items {
		total += int64(it.Qty) * it.Cents
	}
	t.seq++
	r := Receipt{TerminalID: t.ID, Seq: t.seq, PrevHash: t.prev, IssuedAt: time.Now().UTC(), Items: items, TotalCents: total}
	body, err := json.Marshal(r)
	if err != nil {
		return SignedReceipt{}, err
	}
	sig, err := t.key.Sign(rand.Reader, body, &mldsa.Options{Context: sigContext})
	if err != nil {
		return SignedReceipt{}, err
	}
	sr := SignedReceipt{Body: body, Signature: sig}
	t.prev = sr.hash()
	t.log = append(t.log, sr)
	return sr, nil
}

// Batch returns the receipts accumulated while offline.
func (t *Terminal) Batch() []SignedReceipt { return t.log }

// Backend keeps the last accepted state for each terminal.
type Backend struct {
	keys    map[string][]byte
	lastSeq map[string]uint64
	last    map[string][32]byte
}

func NewBackend() *Backend {
	return &Backend{keys: map[string][]byte{}, lastSeq: map[string]uint64{}, last: map[string][32]byte{}}
}

func (b *Backend) Register(id string, pub []byte) { b.keys[id] = pub }

var (
	ErrSignature = errors.New("invalid receipt signature")
	ErrGap       = errors.New("sequence gap: receipts missing or reordered")
	ErrChain     = errors.New("hash chain broken: receipt edited or inserted")
	ErrTotal     = errors.New("total does not match items")
)

// Ingest verifies a whole batch atomically. On error nothing is committed.
func (b *Backend) Ingest(terminalID string, batch []SignedReceipt) (int64, error) {
	pubBytes, ok := b.keys[terminalID]
	if !ok {
		return 0, fmt.Errorf("unknown terminal %q", terminalID)
	}
	pub, err := mldsa.NewPublicKey(params, pubBytes)
	if err != nil {
		return 0, err
	}
	seq, prev := b.lastSeq[terminalID], b.last[terminalID]
	var revenue int64
	for i, sr := range batch {
		if err := mldsa.Verify(pub, sr.Body, sr.Signature, &mldsa.Options{Context: sigContext}); err != nil {
			return 0, fmt.Errorf("receipt %d: %w", i, ErrSignature)
		}
		var r Receipt
		if err := json.Unmarshal(sr.Body, &r); err != nil {
			return 0, err
		}
		if r.TerminalID != terminalID || r.Seq != seq+1 {
			return 0, fmt.Errorf("receipt %d: %w", i, ErrGap)
		}
		if r.PrevHash != prev {
			return 0, fmt.Errorf("receipt %d: %w", i, ErrChain)
		}
		var total int64
		for _, it := range r.Items {
			total += int64(it.Qty) * it.Cents
		}
		if total != r.TotalCents {
			return 0, fmt.Errorf("receipt %d: %w", i, ErrTotal)
		}
		revenue += total
		seq, prev = r.Seq, sr.hash()
	}
	b.lastSeq[terminalID], b.last[terminalID] = seq, prev
	return revenue, nil
}

func main() {
	pos, err := NewTerminal("STORE-042-POS-3")
	if err != nil {
		log.Fatal(err)
	}
	backend := NewBackend()
	backend.Register(pos.ID, pos.PublicKey())

	// Network down: the terminal keeps selling.
	for range 5 {
		if _, err := pos.Sell(Item{"7891000100103", 2, 499}, Item{"7894900011517", 1, 1299}); err != nil {
			log.Fatal(err)
		}
	}
	batch := pos.Batch()
	fmt.Printf("offline receipts: %d, each %d bytes (signature %d)\n",
		len(batch), len(batch[0].Body)+len(batch[0].Signature), len(batch[0].Signature))

	// Attempted fraud: an employee deletes receipt #3 before upload.
	tampered := append(append([]SignedReceipt{}, batch[:2]...), batch[3:]...)
	_, err = backend.Ingest(pos.ID, tampered)
	fmt.Println("batch with deleted receipt:", err)

	// The honest batch.
	revenue, err := backend.Ingest(pos.ID, batch)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("batch accepted, revenue %d.%02d\n", revenue/100, revenue%100)
}
