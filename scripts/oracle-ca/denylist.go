// Produce independently signed v6 denylist fixtures. No key is written to disk.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"log"
	"os"
)

func must[T any](v T, err error) T {
	if err != nil {
		log.Fatal(err)
	}
	return v
}
func main() {
	entries := []map[string]string{}
	for _, path := range os.Args[1:] {
		block, _ := pem.Decode(must(os.ReadFile(path)))
		if block == nil || block.Type != "CERTIFICATE" {
			log.Fatal("invalid fixture")
		}
		cert := must(x509.ParseCertificate(block.Bytes))
		key := must(jwk.PublicKeyOf(cert.PublicKey))
		if err := jwk.AssignKeyID(key); err != nil {
			log.Fatal(err)
		}
		var fp string
		if err := key.Get(jwk.KeyIDKey, &fp); err != nil {
			log.Fatal(err)
		}
		entries = append(entries, map[string]string{"issuer": cert.Issuer.String(), "serialnumber": cert.SerialNumber.String(),
			"jwkthumbprint": fp, "reason": "isolated test"})
	}
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	trusted := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: must(x509.MarshalPKIXPublicKey(public))})
	signed := must(jws.Sign(must(json.Marshal(entries)), jws.WithKey(jwa.EdDSA(), key)))
	if err := json.NewEncoder(os.Stdout).Encode(map[string]string{"trusted": string(trusted), "signed": string(signed)}); err != nil {
		log.Fatal(err)
	}
}
