// Make a fresh, isolated PKI for the two real HTTP verification endpoints.
// No certificate or private key is installed or written to disk.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net"
	"os"
	"time"
)

type object = map[string]any
type identity struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}

func create(parent *identity, template x509.Certificate) *identity {
	key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	if parent == nil {
		parent = &identity{&template, key}
	}
	der := must(x509.CreateCertificate(rand.Reader, &template, parent.cert, &key.PublicKey, parent.key))
	return &identity{must(x509.ParseCertificate(der)), key}
}

func pin(c *identity, algorithm string) string {
	var value []byte
	switch algorithm {
	case "sha1":
		h := sha1.Sum(c.cert.Raw)
		value = h[:]
	case "sha384":
		h := sha512.Sum384(c.cert.Raw)
		value = h[:]
	case "sha512":
		h := sha512.Sum512(c.cert.Raw)
		value = h[:]
	default:
		h := sha256.Sum256(c.cert.Raw)
		value = h[:]
	}
	return "did:x509:0:" + algorithm + ":" + base64.RawURLEncoding.EncodeToString(value)
}

func jwt(key *ecdsa.PrivateKey, header, claims object) string {
	b64 := base64.RawURLEncoding.EncodeToString
	input := b64(must(json.Marshal(header))) + "." + b64(must(json.Marshal(claims)))
	h := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, key, h[:])
	if err != nil {
		panic(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return input + "." + b64(sig)
}

func main() {
	now := time.Now().UTC().Truncate(time.Second)
	ca := x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Offline root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	root := create(nil, ca)
	ca.SerialNumber = big.NewInt(2)
	ca.Subject.CommonName = "Offline intermediate"
	ca.MaxPathLenZero = true
	intermediate := create(root, ca)
	leafTemplate := x509.Certificate{SerialNumber: big.NewInt(3), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		Subject: pkix.Name{CommonName: "Holder test", SerialNumber: "123", Organization: []string{"Health + Care"},
			OrganizationalUnit: []string{"Clinic"}, Locality: []string{"Delft"}, Country: []string{"NL"},
			StreetAddress: []string{"Park 10"}, Province: []string{"ZH"}},
		DNSNames: []string{"unit.example.org"}, IPAddresses: []net.IP{net.ParseIP("192.0.2.1")},
		EmailAddresses: []string{"care@example.org"}}
	leaf := create(intermediate, leafTemplate)
	const holder = "did:web:unit.example.org:iam:test"
	result := map[string]string{}
	reference := pin(root, "sha256")
	signed := func(label string, signer *identity, did string, claims object, mutate func(object, object)) {
		sub := object{"id": holder}
		for k, v := range claims {
			sub[k] = v
		}
		vc := object{"@context": []string{"https://www.w3.org/2018/credentials/v1"}, "type": []string{"VerifiableCredential", "X509Credential"}, "credentialSubject": sub}
		payload := object{"sub": holder, "iss": did, "jti": did + "#54c0219e-0083-41e2-a711-d72dfcbfe3b9", "nbf": now.Add(-time.Second).Unix(), "exp": now.Add(600 * time.Second).Unix(), "vc": vc}
		h := sha256.Sum256(signer.cert.Raw)
		header := object{"typ": "JWT", "kid": did + "#0", "alg": "ES256", "x5t#S256": base64.RawURLEncoding.EncodeToString(h[:]),
			"x5c": [][]byte{signer.cert.Raw, intermediate.cert.Raw, root.cert.Raw}}
		if mutate != nil {
			mutate(header, payload)
		}
		result[label] = jwt(signer.key, header, payload)
	}
	for _, hash := range []string{"sha1", "sha256", "SHA256", "sha384", "sha512"} {
		signed(hash, leaf, pin(root, hash), nil, nil)
	}
	signed("intermediate", leaf, pin(intermediate, "sha256"), nil, nil)
	signed("pinned-leaf", leaf, pin(leaf, "sha256"), nil, nil)
	signed("unknown-root", leaf, pin(create(nil, ca), "sha256"), nil, nil)
	signed("subject", leaf, reference+"::subject:CN:Holder%20test:O:Health%20%2B%20Care:OU:Clinic:C:NL:ST:ZH:L:Delft:STREET:Park%2010:serialNumber:123",
		object{"subject": object{"O": "Health + Care", "C": "NL", "STREET": "Park 10", "serialNumber": "123"}}, nil)
	signed("san", leaf, reference+"::san:dns:unit.example.org:email:care%40example.org:ip:192.0.2.1",
		object{"san": object{"dns": "unit.example.org", "email": "care@example.org", "ip": "192.0.2.1"}}, nil)
	signed("bad-name", leaf, reference+"::subject:CN:Another", nil, nil)
	signed("bad-san", leaf, reference+"::san:dns:another.example.org", nil, nil)
	signed("bad-policy", leaf, reference+"::unknown:CN:Holder%20test", nil, nil)
	signed("missing-policy", leaf, reference+"::subject:CN", nil, nil)
	signed("unsupported-claim", leaf, reference, object{"san": object{"dns": "unit.example.org"}}, nil)
	signed("claim-mismatch", leaf, reference+"::subject:L:Delft", object{"subject": object{"L": "Elsewhere"}}, nil)
	signed("plus", leaf, reference+"::subject:CN:Holder+test", object{"subject": object{"CN": "Holder test"}}, nil)
	signed("groups", leaf, reference+"::subject:L:Delft::subject:C:NL", object{"subject": object{"L": "Delft"}}, nil)
	signed("last-group", leaf, reference+"::subject:L:Delft::subject:C:NL", object{"subject": object{"C": "NL"}}, nil)
	signed("empty-unknown-group", leaf, reference, object{"unknown": object{}}, nil)
	signed("invalid-group-type", leaf, reference+"::san:dns:unit.example.org", object{"san": "unit.example.org"}, nil)
	signed("other-signature", &identity{leaf.cert, root.key}, reference, nil, nil)
	signed("invalid-encoding", leaf, reference+"::subject:CN:Holder%2test", nil, nil)
	signed("unescaped-email", leaf, reference+"::san:email:care@example.org", nil, nil)
	signed("issuer-version", leaf, "did:x509:1:"+reference[len("did:x509:0:"):], nil, nil)
	for label, edit := range map[string]func(object, object){
		"leaf-only":        func(h, p object) { h["x5c"] = [][]byte{leaf.cert.Raw} },
		"wrong-thumbprint": func(h, p object) { h["x5t#S256"] = base64.RawURLEncoding.EncodeToString(make([]byte, 32)) },
		"no-thumbprint":    func(h, p object) { delete(h, "x5t#S256") },
		"no-chain":         func(h, p object) { delete(h, "x5c") },
		"no-anchor":        func(h, p object) { h["x5c"] = [][]byte{leaf.cert.Raw, intermediate.cert.Raw} },
		"wrong-order":      func(h, p object) { h["x5c"] = [][]byte{leaf.cert.Raw, root.cert.Raw, intermediate.cert.Raw} },
		"extra": func(h, p object) {
			h["x5c"] = [][]byte{leaf.cert.Raw, intermediate.cert.Raw, root.cert.Raw, root.cert.Raw}
		},
		"missing-exp":        func(h, p object) { delete(p, "exp") },
		"exp-after-cert":     func(h, p object) { p["exp"] = leaf.cert.NotAfter.Unix() + 1 },
		"issued-before-cert": func(h, p object) { p["nbf"] = leaf.cert.NotBefore.Unix() - 1 },
		"boundaries":         func(h, p object) { p["nbf"] = leaf.cert.NotBefore.Unix(); p["exp"] = leaf.cert.NotAfter.Unix() },
	} {
		signed(label, leaf, reference, nil, edit)
	}
	for label, edit := range map[string]func(*x509.Certificate){
		"future":         func(c *x509.Certificate) { c.NotBefore = now.Add(5 * time.Minute) },
		"expired":        func(c *x509.Certificate) { c.NotAfter = now.Add(-time.Second) },
		"wrong-usage":    func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageKeyEncipherment },
		"client-only":    func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} },
		"agreement-only": func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageKeyAgreement },
	} {
		tpl := leafTemplate
		edit(&tpl)
		signed(label, create(intermediate, tpl), reference, nil, nil)
	}
	if err := json.NewEncoder(os.Stdout).Encode(result); err != nil {
		panic(err)
	}
}
