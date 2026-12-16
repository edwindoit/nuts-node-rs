// Produce ephemeral token_v2 fixtures with the SSH and JOSE dependencies of
// the pinned Go server. Only public keys and short-lived JWTs leave this process.
package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/google/uuid"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"golang.org/x/crypto/ssh"
)

const issuer = "operator@example.test"

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

type fixtures struct {
	Keys           string
	Valid, Invalid []string
}

func (f *fixtures) add(priv crypto.Signer, algorithms ...jwa.SignatureAlgorithm) {
	pub, err := ssh.NewPublicKey(priv.Public())
	check(err)
	f.Keys += fmt.Sprintf("%s %s %s\n", pub.Type(), base64.StdEncoding.EncodeToString(pub.Marshal()), issuer)
	jwkKey, err := jwk.Import(priv)
	check(err)
	thumb, err := jwkKey.Thumbprint(crypto.SHA256)
	check(err)
	now := time.Now().Unix()
	generate := func(alg jwa.SignatureAlgorithm, field string, value any) string {
		claims := map[string]any{"iss": issuer, "sub": "api-user", "aud": "internal.example", "iat": now - 2, "nbf": now - 1, "exp": now + 120, "jti": uuid.NewString()}
		if field != "" {
			claims[field] = value
		}
		payload, err := json.Marshal(claims)
		check(err)
		token, err := jws.Sign(payload, jws.WithKey(alg, jwkKey))
		check(err)
		return string(token)
	}
	for _, kid := range []string{ssh.FingerprintSHA256(pub), base64.RawURLEncoding.EncodeToString(thumb)} {
		check(jwkKey.Set(jwk.KeyIDKey, kid))
		for _, alg := range algorithms {
			f.Valid = append(f.Valid, generate(alg, "", nil))
		}
	}
	if algorithms[0] == jwa.EdDSA() {
		for name, value := range map[string]any{"iss": "unknown", "aud": "other", "jti": "no-id", "iat": now + 600, "nbf": now + 600, "exp": now - 30, "sub": ""} {
			f.Invalid = append(f.Invalid, generate(algorithms[0], name, value))
		}
		f.Invalid = append(f.Invalid, generate(algorithms[0], "exp", now+86400*2))
	}
	if algorithms[0] == jwa.RS512() {
		f.Invalid = append(f.Invalid, generate(jwa.RS256(), "", nil))
	}
}
func main() {
	f := new(fixtures)
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	check(err)
	f.add(ed, jwa.EdDSA())
	for _, choice := range []struct {
		curve elliptic.Curve
		alg   jwa.SignatureAlgorithm
	}{{elliptic.P256(), jwa.ES256()}, {elliptic.P384(), jwa.ES384()}, {elliptic.P521(), jwa.ES512()}} {
		key, err := ecdsa.GenerateKey(choice.curve, rand.Reader)
		check(err)
		f.add(key, choice.alg)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	check(err)
	f.add(key, jwa.RS512(), jwa.PS512())
	check(json.NewEncoder(os.Stdout).Encode(f))
}
