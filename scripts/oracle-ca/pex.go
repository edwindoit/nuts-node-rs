// Run the tag's Presentation Exchange evaluator against the same signed
// credentials and presentation definitions as the Rust integration test.
package main

import (
	"encoding/json"
	"fmt"
	"log"
	"os"

	"github.com/nuts-foundation/go-did/vc"
	"github.com/nuts-foundation/nuts-node/v6/vcr/pe"
)

type example struct {
	Definition  json.RawMessage
	Credentials []string
}

func evaluate(e example) (any, error) {
	definition, err := pe.ParsePresentationDefinition(e.Definition)
	if err != nil {
		return nil, fmt.Errorf("parse definition: %w", err)
	}
	credentials := make([]vc.VerifiableCredential, 0, len(e.Credentials))
	for _, raw := range e.Credentials {
		credential, err := vc.ParseVerifiableCredential(raw)
		if err != nil {
			return nil, err
		}
		credentials = append(credentials, *credential)
	}
	selected, maps, err := definition.Match(credentials)
	if err != nil {
		return nil, nil
	}
	candidates := make(map[string]vc.VerifiableCredential)
	for i, mapping := range maps {
		candidates[mapping.Id] = selected[i]
	}
	fields, err := definition.ResolveConstraintsFields(candidates)
	if err != nil {
		return nil, err
	}
	// The submission builder omits [0] on a singleton credential.
	if len(maps) == 1 {
		maps[0].Path = "$.verifiableCredential"
	}
	if len(maps) == 0 {
		maps = []pe.InputDescriptorMappingObject{}
	}
	return map[string]any{"mappings": maps, "fields": fields}, nil
}

func main() {
	var examples []example
	if err := json.NewDecoder(os.Stdin).Decode(&examples); err != nil {
		log.Fatal(err)
	}
	results := make([]any, len(examples))
	for i, e := range examples {
		r, err := evaluate(e)
		if err != nil {
			log.Fatalf("case %d: %s", i, err)
		}
		results[i] = r
	}
	if err := json.NewEncoder(os.Stdout).Encode(results); err != nil {
		log.Fatal(err)
	}
}
