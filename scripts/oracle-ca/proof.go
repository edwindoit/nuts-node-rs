// Test-only verifier using the JOSE dependency pinned by the Go release.
package main

import (
	"encoding/json"
	"log"
	"os"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
)

func main() {
	var input struct {
		Key   json.RawMessage
		Proof string
	}
	if err := json.NewDecoder(os.Stdin).Decode(&input); err != nil {
		log.Fatal(err)
	}
	k, err := jwk.ParseKey(input.Key)
	if err != nil {
		log.Fatal(err)
	}
	if _, err := jws.Verify([]byte(input.Proof), jws.WithKey(jwa.ES256(), k)); err != nil {
		log.Fatal(err)
	}
}
