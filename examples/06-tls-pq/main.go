// Example 06: fully post-quantum TLS 1.3 in Go 1.27.
//
//   - Key exchange: X25519MLKEM768 (hybrid, the default since Go 1.24).
//   - Authentication: X.509 certificate with an ML-DSA-65 key and signature.
//
// Server and client run in the same process on 127.0.0.1.
package main

import (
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
	"time"
)

// NewMLDSACert creates a self-signed ML-DSA-65 certificate for "localhost".
func NewMLDSACert() (tls.Certificate, *x509.Certificate, error) {
	sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "localhost", Organization: []string{"pqc-go"}},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	// Self-signed: template and parent are the same.
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, sk.PublicKey(), sk)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: sk, Leaf: leaf}, leaf, nil
}

// Result describes what was negotiated in the handshake.
type Result struct {
	Version   uint16
	CurveID   tls.CurveID
	Cipher    uint16
	PeerKey   x509.PublicKeyAlgorithm
	PeerSig   x509.SignatureAlgorithm
	Plaintext string
}

// Handshake starts a TLS server, connects a client and returns the result.
// An empty clientCurves uses Go's defaults.
func Handshake(cert tls.Certificate, leaf *x509.Certificate, clientCurves []tls.CurveID) (Result, error) {
	srvCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvCfg)
	if err != nil {
		return Result{}, err
	}
	defer ln.Close()

	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.WriteString(c, "hello from a post-quantum server")
	}()

	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	cliCfg := &tls.Config{
		RootCAs:          roots,
		ServerName:       "localhost",
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: clientCurves,
	}
	conn, err := tls.Dial("tcp", ln.Addr().String(), cliCfg)
	if err != nil {
		return Result{}, err
	}
	defer conn.Close()

	body, err := io.ReadAll(conn)
	if err != nil {
		return Result{}, err
	}
	st := conn.ConnectionState()
	peer := st.PeerCertificates[0]
	return Result{
		Version:   st.Version,
		CurveID:   st.CurveID,
		Cipher:    st.CipherSuite,
		PeerKey:   peer.PublicKeyAlgorithm,
		PeerSig:   peer.SignatureAlgorithm,
		Plaintext: string(body),
	}, nil
}

func main() {
	cert, leaf, err := NewMLDSACert()
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("certificate: %d bytes DER (key %s, signature %s)\n\n",
		len(cert.Certificate[0]), leaf.PublicKeyAlgorithm, leaf.SignatureAlgorithm)

	cases := []struct {
		name   string
		curves []tls.CurveID
	}{
		{"Go default", nil},
		{"X25519MLKEM768", []tls.CurveID{tls.X25519MLKEM768}},
		{"SecP256r1MLKEM768", []tls.CurveID{tls.SecP256r1MLKEM768}},
		{"SecP384r1MLKEM1024", []tls.CurveID{tls.SecP384r1MLKEM1024}},
		{"classical X25519 only", []tls.CurveID{tls.X25519}},
	}
	for _, c := range cases {
		r, err := Handshake(cert, leaf, c.curves)
		if err != nil {
			log.Fatalf("%s: %v", c.name, err)
		}
		fmt.Printf("%-22s -> key exchange %-20s %s, cert %s\n",
			c.name, r.CurveID, tls.CipherSuiteName(r.Cipher), r.PeerKey)
	}
}
