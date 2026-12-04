// Use case: microservices / service mesh — mutual TLS with a post-quantum
// internal PKI.
//
// Internal service-to-service traffic is the easiest place to deploy
// post-quantum authentication today: you control both ends and the CA.
//
//   - Root CA: ML-DSA-87 (highest level, long-lived).
//   - Workload certificates: ML-DSA-65, short-lived, with SPIFFE-style URI
//     identities (spiffe://trust-domain/ns/<ns>/sa/<service>).
//   - Key exchange: Go's default, hybrid X25519MLKEM768.
//   - Authorization: the server allows only listed caller identities.
package main

import (
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const trustDomain = "spiffe://example.internal"

// CA is the mesh's internal certificate authority.
type CA struct {
	cert *x509.Certificate
	key  *mldsa.PrivateKey
	Pool *x509.CertPool
}

func serial() *big.Int {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	return n
}

func NewCA(name string) (*CA, error) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial(),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.PublicKey(), key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &CA{cert: cert, key: key, Pool: pool}, nil
}

// Issue creates a 24h ML-DSA-65 workload certificate for ns/service.
func (ca *CA) Issue(ns, service string) (tls.Certificate, error) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return tls.Certificate{}, err
	}
	id, _ := url.Parse(fmt.Sprintf("%s/ns/%s/sa/%s", trustDomain, ns, service))
	tmpl := &x509.Certificate{
		SerialNumber: serial(),
		Subject:      pkix.Name{CommonName: service},
		DNSNames:     []string{fmt.Sprintf("%s.%s.svc", service, ns)},
		URIs:         []*url.URL{id},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, key.PublicKey(), crypto.Signer(ca.key))
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, _ := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, nil
}

func identity(c *x509.Certificate) string {
	if len(c.URIs) == 0 {
		return ""
	}
	return c.URIs[0].String()
}

// Serve starts a service that only accepts callers in allowed.
func Serve(ca *CA, cert tls.Certificate, allowed ...string) (addr string, stop func(), err error) {
	allow := map[string]bool{}
	for _, a := range allowed {
		allow[a] = true
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/balance", func(w http.ResponseWriter, r *http.Request) {
		caller := identity(r.TLS.PeerCertificates[0])
		if !allow[caller] {
			http.Error(w, "forbidden for "+caller, http.StatusForbidden)
			return
		}
		fmt.Fprintf(w, "ok caller=%s kex=%s", caller, r.TLS.CurveID)
	})
	srv := &http.Server{
		Handler: mux,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{cert},
			ClientCAs:    ca.Pool,
			ClientAuth:   tls.RequireAndVerifyClientCert,
			MinVersion:   tls.VersionTLS13,
		},
		ErrorLog: log.New(io.Discard, "", 0),
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	return ln.Addr().String(), func() { _ = srv.Close() }, nil
}

// Call makes an mTLS request as the holder of cert.
func Call(ca *CA, cert *tls.Certificate, addr, serverName string) (int, string, error) {
	cfg := &tls.Config{RootCAs: ca.Pool, ServerName: serverName, MinVersion: tls.VersionTLS13}
	if cert != nil {
		cfg.Certificates = []tls.Certificate{*cert}
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}, Timeout: 5 * time.Second}
	resp, err := client.Get("https://" + addr + "/balance")
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body), nil
}

func main() {
	ca, err := NewCA("example.internal mesh root")
	if err != nil {
		log.Fatal(err)
	}
	ledger, _ := ca.Issue("prod", "ledger")
	payments, _ := ca.Issue("prod", "payments")
	marketing, _ := ca.Issue("prod", "marketing")
	fmt.Printf("root CA cert %d bytes (ML-DSA-87), workload cert %d bytes (ML-DSA-65)\n",
		len(ca.cert.Raw), len(ledger.Certificate[0]))

	addr, stop, err := Serve(ca, ledger, trustDomain+"/ns/prod/sa/payments")
	if err != nil {
		log.Fatal(err)
	}
	defer stop()

	for _, c := range []struct {
		name string
		cert tls.Certificate
	}{{"payments", payments}, {"marketing", marketing}} {
		code, body, err := Call(ca, &c.cert, addr, "ledger.prod.svc")
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("%s -> ledger: %d %s\n", c.name, code, strings.TrimSpace(body))
	}

	_, _, err = Call(ca, nil, addr, "ledger.prod.svc")
	fmt.Println("no client certificate rejected:", err != nil)

	rogue, _ := NewCA("rogue")
	impostor, _ := rogue.Issue("prod", "payments")
	_, _, err = Call(ca, &impostor, addr, "ledger.prod.svc")
	fmt.Println("certificate from a rogue CA rejected:", err != nil)
}
