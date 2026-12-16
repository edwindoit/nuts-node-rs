// Added to package main by an in-memory Go source overlay for local tests.
// darwin does not use SSL_CERT_FILE. Only the test process trusts this CA.
package main

import (
	"crypto/x509"
	"github.com/nuts-foundation/nuts-node/v6/http/client"
	"log"
	"os"
)

func init() {
	data, err := os.ReadFile(os.Getenv("NUTS_INTEROP_CA"))
	if err != nil {
		log.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(data) {
		log.Fatal("invalid interop CA")
	}
	client.SafeHttpTransport.TLSClientConfig.RootCAs = roots
}
