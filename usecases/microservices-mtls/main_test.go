package main

import (
	"net/http"
	"strings"
	"testing"
)

func TestMeshAuthorization(t *testing.T) {
	ca, err := NewCA("root")
	if err != nil {
		t.Fatal(err)
	}
	ledger, _ := ca.Issue("prod", "ledger")
	payments, _ := ca.Issue("prod", "payments")
	other, _ := ca.Issue("dev", "payments") // same service, other namespace

	addr, stop, err := Serve(ca, ledger, trustDomain+"/ns/prod/sa/payments")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()

	code, body, err := Call(ca, &payments, addr, "ledger.prod.svc")
	if err != nil || code != http.StatusOK {
		t.Fatalf("allowed caller: %d %v", code, err)
	}
	if !strings.Contains(body, "kex=X25519MLKEM768") {
		t.Errorf("expected hybrid key exchange, got %q", body)
	}

	code, _, err = Call(ca, &other, addr, "ledger.prod.svc")
	if err != nil || code != http.StatusForbidden {
		t.Fatalf("other namespace: %d %v", code, err)
	}

	if _, _, err := Call(ca, nil, addr, "ledger.prod.svc"); err == nil {
		t.Fatal("request without client certificate succeeded")
	}

	rogue, _ := NewCA("rogue")
	imp, _ := rogue.Issue("prod", "payments")
	if _, _, err := Call(ca, &imp, addr, "ledger.prod.svc"); err == nil {
		t.Fatal("rogue CA certificate accepted")
	}

	if _, _, err := Call(ca, &payments, addr, "wrong.prod.svc"); err == nil {
		t.Fatal("server name mismatch accepted")
	}
}
