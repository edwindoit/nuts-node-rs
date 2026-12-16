// Driver for the public OpenID4VCI library. v6.2.23's automatic sender is
// only reached through did:nuts publication. Keep the web-only server and
// its real session database. Accept an explicit offer command over stdin.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/nuts-foundation/go-did/did"
	"github.com/nuts-foundation/go-did/vc"
	"github.com/nuts-foundation/nuts-node/v6/cmd"
	"github.com/nuts-foundation/nuts-node/v6/vcr"
)

type instruction struct {
	Credential json.RawMessage
	Wallet     string
}

func offer(ctx context.Context, handler vcr.VCR, in instruction) error {
	credential, err := vc.ParseVerifiableCredential(string(in.Credential))
	if err != nil {
		return err
	}
	issuer, err := did.ParseDID(credential.Issuer.String())
	if err != nil {
		return err
	}
	sender, err := handler.GetOpenIDIssuer(ctx, *issuer)
	if err != nil {
		return err
	}
	return sender.OfferCredential(ctx, *credential, in.Wallet)
}
func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	system := cmd.CreateSystem(cancel)
	handler := system.FindEngineByName(vcr.ModuleName).(vcr.VCR)
	go func() {
		input := json.NewDecoder(os.Stdin)
		for {
			var in instruction
			if input.Decode(&in) != nil {
				return
			}
			if err := offer(ctx, handler, in); err != nil {
				fmt.Fprintln(os.Stderr, "test driver offer failed", err)
			}
		}
	}()
	if err := cmd.Execute(ctx, system); err != nil {
		log.Fatal(err)
	}
}
