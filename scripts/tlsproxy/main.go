// Test-only HTTPS termination for did:web, OAuth and Discovery. The CA and
// server private keys exist only in this process. No system trust changes.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

func must[T any](v T, err error) T {
	if err != nil {
		log.Fatal(err)
	}
	return v
}
func main() {
	if len(os.Args) < 3 {
		log.Fatal("expected ca file and target ports")
	}
	caKey := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Isolated Nuts interoperability CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	root := must(x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey))
	if err := os.WriteFile(os.Args[1], pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root}), 0600); err != nil {
		log.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	cert := must(x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey))
	if err := os.WriteFile(os.Args[1]+".server", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}), 0600); err != nil {
		log.Fatal(err)
	}
	// The pinned OpenID4VCI client uses a separate mutual TLS config.
	// Only its ephemeral client key is exported to the private test directory.
	mutual := os.Getenv("NUTS_TEST_MTLS") == "1"
	listeners := make([]net.Listener, len(os.Args)-2)
	var ports []int
	for i := range listeners {
		listeners[i] = must(net.Listen("tcp4", "127.0.0.1:0"))
		ports = append(ports, listeners[i].Addr().(*net.TCPAddr).Port)
	}
	clientKey := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	client := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	if mutual {
		// The local HEAD probe must use this test origin, not port 443.
		client.DNSNames = nil
		client.Subject.CommonName = fmt.Sprintf("localhost:%d", ports[0])
	}
	clientCert := must(x509.CreateCertificate(rand.Reader, client, ca, &clientKey.PublicKey, caKey))
	if err := os.WriteFile(os.Args[1]+".client", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientCert}), 0600); err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(os.Args[1]+".key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: must(x509.MarshalPKCS8PrivateKey(clientKey))}), 0600); err != nil {
		log.Fatal(err)
	}
	for i, arg := range os.Args[2:] {
		p := must(strconv.ParseUint(arg, 10, 16))
		target := must(url.Parse(fmt.Sprintf("http://127.0.0.1:%d", p)))
		listener := listeners[i]
		server := &http.Server{Handler: httputil.NewSingleHostReverseProxy(target), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{cert}, PrivateKey: key}}}}
		if mutual {
			clients := x509.NewCertPool()
			clients.AddCert(must(x509.ParseCertificate(root)))
			server.TLSConfig.ClientAuth = tls.VerifyClientCertIfGiven
			server.TLSConfig.ClientCAs = clients
			next := server.Handler
			server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				// N2N must present a verified certificate. Other origins
				// must never see it, including DID and status resolution.
				if (len(r.TLS.VerifiedChains) > 0) != strings.HasPrefix(r.URL.Path, "/n2n/") {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				next.ServeHTTP(w, r)
			})
		}
		go func() { log.Fatal(server.ServeTLS(listener, "", "")) }()
	}
	if err := json.NewEncoder(os.Stdout).Encode(ports); err != nil {
		log.Fatal(err)
	}
	select {}
}
