// HTTPS navigation adapter for the pinned employee test. Only the two
// temporary public listeners are reachable. No system trust changes.
package openid4vp_employeecredential

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"strings"
	"time"
)

var (
	publicA = os.Getenv("PUBLIC_A")
	publicB = os.Getenv("PUBLIC_B")
)

func followRedirects(ctx context.Context, start string) error {
	cert, err := os.ReadFile(os.Getenv("TEST_CA"))
	if err != nil {
		return err
	}
	ca := x509.NewCertPool()
	if !ca.AppendCertsFromPEM(cert) {
		return errors.New("test CA not loaded")
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		return err
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: ca, MinVersion: tls.VersionTLS12}}
	defer transport.CloseIdleConnections()
	client := http.Client{
		Timeout: 10 * time.Second, Transport: transport, Jar: jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	target, err := url.Parse(start)
	if err != nil {
		return errors.New("invalid initial redirect")
	}
	// Client landing, authorization server, wallet, then client callback.
	for i, origin := range []string{publicB, publicA, publicB, publicB} {
		if target.Scheme != "https" || target.Hostname() != "localhost" ||
			target.User != nil || "https://"+target.Host != origin || !strings.HasPrefix(target.Path, "/oauth2/") {
			return fmt.Errorf("unexpected origin or path at redirect %d", i)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
		if err != nil {
			return errors.New("invalid request URI")
		}
		resp, err := client.Do(req)
		if err != nil {
			return fmt.Errorf("HTTPS navigation failed at redirect %d", i)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusFound {
			return fmt.Errorf("redirect %d returned HTTP %d", i, resp.StatusCode)
		}
		target, err = resp.Location()
		if err != nil {
			return fmt.Errorf("no valid location at redirect %d", i)
		}
	}
	if target.String() != publicA && target.String() != publicA+"/" {
		return errors.New("the callback did not return to the registered URI")
	}
	return nil
}
