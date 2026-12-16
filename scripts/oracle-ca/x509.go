// Sign the tag's X509Credential profile with its fake UZI fixture.
// The Compose suite uses an unpinned external toolkit image for this step.
package main

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lestrrat-go/jwx/v3/cert"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/nuts-foundation/nuts-node/v6/vdr/didx509"
)

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
func otherName(c *x509.Certificate) string {
	for _, e := range c.Extensions {
		if !e.Id.Equal(didx509.SubjectAlternativeNameType) {
			continue
		}
		var names []asn1.RawValue
		_, err := asn1.Unmarshal(e.Value, &names)
		check(err)
		for _, n := range names {
			if n.Class != asn1.ClassContextSpecific || n.Tag != 0 {
				continue
			}
			var other didx509.OtherName
			_, err = asn1.UnmarshalWithParams(n.FullBytes, &other, "tag:0")
			check(err)
			if other.TypeID.Equal(didx509.OtherNameType) {
				var s string
				_, err = asn1.Unmarshal(other.Value.Bytes, &s)
				check(err)
				return s
			}
		}
	}
	log.Fatal("missing otherName")
	return ""
}
func fp(data []byte) string {
	digest := sha256.Sum256(data)
	return base64.RawURLEncoding.EncodeToString(digest[:])
}
func main() {
	if len(os.Args) != 3 {
		log.Fatal("expected pinned test certificate directory and holder DID")
	}
	d, holder := os.Args[1], os.Args[2]
	pair, err := tls.LoadX509KeyPair(filepath.Join(d, "nodeA.pem"), filepath.Join(d, "nodeA.key"))
	check(err)
	c := pair.Leaf
	raw, err := os.ReadFile(filepath.Join(d, "nodeA-chain.pem"))
	check(err)
	rootPEM, _ := pem.Decode(raw)
	if rootPEM == nil {
		log.Fatal("missing root")
	}
	pair.Certificate = append(pair.Certificate, rootPEM.Bytes)
	root, err := x509.ParseCertificate(pair.Certificate[len(pair.Certificate)-1])
	check(err)
	if root.Subject.CommonName != "Fake UZI Root CA" {
		log.Fatal("unexpected test root")
	}
	other := otherName(c)
	esc := url.PathEscape
	name, city := c.Subject.Organization[0], c.Subject.Locality[0]
	did := strings.Join([]string{"did:x509:0:sha256", fp(root.Raw), ":subject:O", esc(name), "L", esc(city), ":san:otherName", esc(other)}, ":")
	now := time.Now().UTC()
	if holder == "inspect" {
		fmt.Println(did, c.NotBefore, c.NotAfter, root.NotAfter, c.KeyUsage)
		return
	}
	if !strings.HasPrefix(holder, "did:web:") || now.Before(c.NotBefore) || now.Add(24*time.Hour).After(c.NotAfter) {
		log.Fatal("invalid holder or expired fixture")
	}
	var chain cert.Chain
	for _, der := range pair.Certificate {
		check(chain.AddString(base64.StdEncoding.EncodeToString(der)))
	}
	h := jws.NewHeaders()
	check(h.Set(jws.X509CertChainKey, &chain))
	check(h.Set(jws.X509CertThumbprintS256Key, fp(c.Raw)))
	check(h.Set(jws.KeyIDKey, did+"#0"))
	check(h.Set(jws.TypeKey, "JWT"))
	sub := map[string]any{"id": holder, "subject": map[string]string{"O": name, "L": city}, "san": map[string]string{"otherName": other}}
	vc := map[string]any{"@context": []string{"https://www.w3.org/2018/credentials/v1"}, "type": []string{"VerifiableCredential", "X509Credential"}, "credentialSubject": sub}
	payload, err := json.Marshal(map[string]any{"iss": did, "sub": holder, "nbf": now.Unix(), "exp": now.Add(24 * time.Hour).Unix(), "jti": did + "#" + uuid.NewString(), "vc": vc})
	check(err)
	token, err := jws.Sign(payload, jws.WithKey(jwa.PS256(), pair.PrivateKey, jws.WithProtectedHeaders(h)))
	check(err)
	fmt.Println(string(token))
}
