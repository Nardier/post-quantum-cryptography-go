package main

import (
	"errors"
	"testing"
	"time"
)

func newIns(to string) Instruction {
	return Instruction{MsgID: newMsgID(), CreatedAt: time.Now(), To: to, Amount: "10.00", Currency: "EUR"}
}

func TestHappyPath(t *testing.T) {
	ch, pub, a, _, err := Setup()
	if err != nil {
		t.Fatal(err)
	}
	w, err := a.Send(newIns(ch.ID), pub)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ch.Receive(w)
	if err != nil {
		t.Fatal(err)
	}
	if got.From != "BANK-A" || got.Amount != "10.00" {
		t.Fatalf("unexpected instruction %+v", got)
	}
}

func TestReplayRejected(t *testing.T) {
	ch, pub, a, _, _ := Setup()
	w, _ := a.Send(newIns(ch.ID), pub)
	if _, err := ch.Receive(w); err != nil {
		t.Fatal(err)
	}
	if _, err := ch.Receive(w); !errors.Is(err, ErrReplay) {
		t.Fatalf("want ErrReplay, got %v", err)
	}
}

func TestStaleRejected(t *testing.T) {
	ch, pub, a, _, _ := Setup()
	ins := newIns(ch.ID)
	ins.CreatedAt = time.Now().Add(-time.Hour)
	w, _ := a.Send(ins, pub)
	if _, err := ch.Receive(w); !errors.Is(err, ErrStale) {
		t.Fatalf("want ErrStale, got %v", err)
	}
}

func TestHeaderSwapRejected(t *testing.T) {
	ch, pub, a, _, _ := Setup()
	w, _ := a.Send(newIns(ch.ID), pub)
	w.From = "BANK-B"
	// The HPKE info no longer matches, so decryption fails.
	if _, err := ch.Receive(w); err == nil {
		t.Fatal("swapped sender accepted")
	}
}

func TestUnregisteredBankRejected(t *testing.T) {
	ch, pub, a, _, _ := Setup()
	delete(ch.registry, "BANK-A")
	w, _ := a.Send(newIns(ch.ID), pub)
	if _, err := ch.Receive(w); !errors.Is(err, ErrUnknownSender) {
		t.Fatalf("want ErrUnknownSender, got %v", err)
	}
}

func TestImpersonationRejected(t *testing.T) {
	ch, pub, _, b, _ := Setup()
	// BANK-B signs with its own key but claims to be BANK-A.
	b.ID = "BANK-A"
	w, _ := b.Send(newIns(ch.ID), pub)
	if _, err := ch.Receive(w); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("want ErrBadSignature, got %v", err)
	}
}
