package main

import (
	"bytes"
	"errors"
	"testing"
)

func setup(t *testing.T, n int) (*Terminal, *Backend, []SignedReceipt) {
	t.Helper()
	pos, err := NewTerminal("T1")
	if err != nil {
		t.Fatal(err)
	}
	b := NewBackend()
	b.Register(pos.ID, pos.PublicKey())
	for range n {
		if _, err := pos.Sell(Item{"sku", 1, 100}); err != nil {
			t.Fatal(err)
		}
	}
	return pos, b, pos.Batch()
}

func TestHonestBatch(t *testing.T) {
	_, b, batch := setup(t, 4)
	rev, err := b.Ingest("T1", batch)
	if err != nil {
		t.Fatal(err)
	}
	if rev != 400 {
		t.Fatalf("revenue %d", rev)
	}
}

func TestIncrementalBatches(t *testing.T) {
	pos, b, batch := setup(t, 2)
	if _, err := b.Ingest("T1", batch); err != nil {
		t.Fatal(err)
	}
	pos.log = nil
	_, _ = pos.Sell(Item{"sku", 3, 100})
	if _, err := b.Ingest("T1", pos.Batch()); err != nil {
		t.Fatalf("second batch: %v", err)
	}
}

func TestDeletedReceipt(t *testing.T) {
	_, b, batch := setup(t, 4)
	bad := append(append([]SignedReceipt{}, batch[:1]...), batch[2:]...)
	if _, err := b.Ingest("T1", bad); !errors.Is(err, ErrGap) {
		t.Fatalf("want ErrGap, got %v", err)
	}
}

func TestReordered(t *testing.T) {
	_, b, batch := setup(t, 3)
	bad := []SignedReceipt{batch[0], batch[2], batch[1]}
	if _, err := b.Ingest("T1", bad); !errors.Is(err, ErrGap) {
		t.Fatalf("want ErrGap, got %v", err)
	}
}

func TestEditedReceipt(t *testing.T) {
	_, b, batch := setup(t, 2)
	batch[1].Body = bytes.Replace(batch[1].Body, []byte(`"unit_cents":100`), []byte(`"unit_cents":1`), 1)
	if _, err := b.Ingest("T1", batch); !errors.Is(err, ErrSignature) {
		t.Fatalf("want ErrSignature, got %v", err)
	}
}

func TestFailedBatchCommitsNothing(t *testing.T) {
	_, b, batch := setup(t, 3)
	bad := []SignedReceipt{batch[0], batch[2]}
	if _, err := b.Ingest("T1", bad); err == nil {
		t.Fatal("bad batch accepted")
	}
	if _, err := b.Ingest("T1", batch); err != nil {
		t.Fatalf("honest batch after failure: %v", err)
	}
}
