// Added only to the Go test package via -overlay. The server and its
// production sources are untouched. Setup prepares real signed tokens.
package iam

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwt"
	"github.com/nuts-foundation/go-did/vc"
	"github.com/nuts-foundation/nuts-node/v6/audit"
	nuts "github.com/nuts-foundation/nuts-node/v6/crypto"
	"github.com/nuts-foundation/nuts-node/v6/storage"
	"github.com/nuts-foundation/nuts-node/v6/vcr/pe"
)

const benchDID = "did:web:issuer.example:iam:clinic"
const benchPolicy = `{"id":"organization",
  "format":{"jwt_vp":{"alg":["ES256"]},"jwt_vc":{"alg":["ES256"]}},
  "input_descriptors":[{"id":"clinic","constraints":{"fields":[
    {"path":["$.type"],"filter":{"type":"string","const":"NutsOrganizationCredential"}},
    {"id":"city","path":["$.credentialSubject[0].organization.city"],"filter":{"type":"string","const":"Delft"}},
    {"id":"name","path":["$.credentialSubject[0].organization.name"],"filter":{"type":"string","pattern":"^Clinic [A-Z]$"}}]}}]}`

func benchCheck(b *testing.B, err error) {
	b.Helper()
	if err != nil {
		b.Fatal(err)
	}
}

func benchSign(b *testing.B, key crypto.Signer, alg jwa.SignatureAlgorithm, payload map[string]any) string {
	token, err := nuts.SignJWT(audit.TestContext(), key, alg, payload, map[string]any{"kid": benchDID + "#sign"})
	benchCheck(b, err)
	return token
}

func BenchmarkNutsJWS(b *testing.B) {
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	benchCheck(b, err)
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	benchCheck(b, err)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	benchCheck(b, err)
	ps, err := rsa.GenerateKey(rand.Reader, 3072)
	benchCheck(b, err)
	now := time.Now()
	claims := map[string]any{"iss": benchDID, "sub": "did:web:holder.example:iam:patient", "iat": now,
		"nbf": now, "exp": now.Add(15 * time.Minute), "aud": "https://service.example/oauth2/app",
		"jti": nuts.GenerateNonce(), "scope": "test"}
	for _, c := range []struct {
		alg jwa.SignatureAlgorithm
		key crypto.Signer
	}{
		{jwa.EdDSA(), ed}, {jwa.ES256(), p256}, {jwa.ES384(), p384}, {jwa.PS256(), ps},
	} {
		token := benchSign(b, c.key, c.alg, claims)
		public := c.key.Public()
		resolve := func(string) (crypto.PublicKey, error) { return public, nil }
		b.Run(c.alg.String(), func(b *testing.B) {
			// As in Compact::claims, check the signature but not clock policy.
			for b.Loop() {
				if _, err := nuts.ParseJWT(token, resolve, jwt.WithValidate(false)); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// The Go wrapper needs only the real in-memory session database here.
type benchStorage struct {
	storage.Engine
	sessions storage.SessionDatabase
}

func (s benchStorage) GetSessionDatabase() storage.SessionDatabase { return s.sessions }

func BenchmarkNutsPolicy(b *testing.B) {
	def, err := pe.ParsePresentationDefinition([]byte(benchPolicy))
	benchCheck(b, err)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	benchCheck(b, err)
	now := time.Now()
	var wallet []vc.VerifiableCredential
	for _, city := range []string{"Rotterdam", "Delft"} {
		signed := benchSign(b, key, jwa.ES256(), map[string]any{
			"iss": benchDID, "sub": benchDID, "jti": benchDID + "#" + city, "nbf": now,
			"vc": map[string]any{"@context": []string{"https://www.w3.org/2018/credentials/v1", "https://nuts.nl/credentials/v1"},
				"type":              []string{"NutsOrganizationCredential", "VerifiableCredential"},
				"credentialSubject": map[string]any{"organization": map[string]string{"city": city, "name": "Clinic A"}}},
		})
		cred, err := vc.ParseVerifiableCredential(signed)
		benchCheck(b, err)
		wallet = append(wallet, *cred)
	}
	selected, mappings, err := def.Match(wallet)
	benchCheck(b, err)
	fields, err := def.ResolveConstraintsFields(map[string]vc.VerifiableCredential{mappings[0].Id: selected[0]})
	benchCheck(b, err)
	if fields["city"] != "Delft" {
		b.Fatal("unexpected claim")
	}
	b.Run("PEX/match", func(b *testing.B) {
		for b.Loop() {
			if _, _, err := def.Match(wallet); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("PEX/miss", func(b *testing.B) {
		for b.Loop() {
			if _, _, err := def.Match(wallet[:1]); !errors.Is(err, pe.ErrNoCredentials) {
				b.Fatal("unexpected match", err)
			}
		}
	})
	b.Run("PEX/select", func(b *testing.B) {
		for b.Loop() {
			sel, ids, err := def.Match(wallet)
			if err != nil {
				b.Fatal(err)
			}
			if _, err = def.ResolveConstraintsFields(map[string]vc.VerifiableCredential{ids[0].Id: sel[0]}); err != nil {
				b.Fatal(err)
			}
		}
	})
	signed := benchSign(b, key, jwa.ES256(), map[string]any{"iss": benchDID, "iat": now, "aud": "https://bench.example/oauth2/app", "nonce": nuts.GenerateNonce(),
		"vp": map[string]any{"@context": []string{"https://www.w3.org/2018/credentials/v1"}, "type": "VerifiablePresentation",
			"holder": benchDID, "verifiableCredential": []string{selected[0].Raw()}}})
	vp, err := vc.ParseVerifiablePresentation(signed)
	benchCheck(b, err)
	sessions := storage.NewInMemorySessionDatabase()
	defer sessions.Close()
	w := Wrapper{storageEngine: benchStorage{sessions: sessions}}
	token := AccessToken{Token: nuts.GenerateNonce(), IssuedAt: now, Expiration: now.Add(15 * time.Minute), Scope: "bench",
		Issuer: "https://bench.example/oauth2/app", ClientId: "https://bench.example/oauth2/app",
		VPToken: []VerifiablePresentation{*vp}, InputDescriptorConstraintIdMap: fields,
		PresentationDefinitions: pe.WalletOwnerMapping{pe.WalletOwnerOrganization: *def},
		PresentationSubmissions: map[string]pe.PresentationSubmission{"organization": {Id: nuts.GenerateNonce(), DefinitionId: def.Id, DescriptorMap: mappings}}}
	benchCheck(b, w.accessTokenServerStore().Put(token.Token, token))
	request := &http.Request{Header: http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}}
	ctx := context.WithValue(context.Background(), httpRequestContextKey{}, request)
	for _, name := range []string{"standard", "extended", "unknown_memory"} {
		input := TokenIntrospectionRequest{Token: token.Token}
		if name == "unknown_memory" {
			input.Token = nuts.GenerateNonce()
		}
		call := func() ([]byte, error) {
			var v any
			var err error
			if name == "extended" {
				v, err = w.IntrospectAccessTokenExtended(ctx, IntrospectAccessTokenExtendedRequestObject{Body: &input})
			} else {
				v, err = w.IntrospectAccessToken(ctx, IntrospectAccessTokenRequestObject{Body: &input})
			}
			if err != nil {
				return nil, err
			}
			return json.Marshal(v)
		}
		raw, err := call()
		benchCheck(b, err)
		var got struct {
			Active bool
			Vps    []any
			City   string
		}
		benchCheck(b, json.Unmarshal(raw, &got))
		if got.Active != (name != "unknown_memory") || (name == "standard" && got.City != "Delft") || (len(got.Vps) > 0) != (name == "extended") {
			b.Fatal("unexpected introspection result", name, got.Active, len(got.Vps))
		}
		b.Run("RFC7662/"+name, func(b *testing.B) {
			for b.Loop() {
				if _, err := call(); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
