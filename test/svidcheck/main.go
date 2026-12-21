// Command svidcheck verifies a certificate chain as an X.509-SVID with
// go-spiffe x509svid.ParseAndVerify and prints the SPIFFE ID. The e2e suite
// runs it as the go-spiffe consumer of the X.509-SVID profile (ADR-0010).
//
// It is a separate module, so that go-spiffe and the module versions that it
// selects do not enter the go.mod of the signer.
package main

import (
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
)

func main() {
	trustDomain := flag.String("trust-domain", "", "Trust domain of the bundle.")
	chainPath := flag.String("chain", "", "PEM file with the leaf first, then the intermediates.")
	bundlePath := flag.String("bundle", "", "PEM file with the X.509 authorities of the trust domain.")
	flag.Parse()

	id, err := verify(*trustDomain, *chainPath, *bundlePath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "svidcheck:", err)
		os.Exit(1)
	}
	fmt.Println(id)
}

func verify(trustDomain, chainPath, bundlePath string) (string, error) {
	td, err := spiffeid.TrustDomainFromString(trustDomain)
	if err != nil {
		return "", fmt.Errorf("trust domain: %w", err)
	}
	bundle, err := x509bundle.Load(td, bundlePath)
	if err != nil {
		return "", fmt.Errorf("bundle: %w", err)
	}
	//nolint:gosec // G304: the e2e suite passes a path in its own temporary directory; test tool only.
	data, err := os.ReadFile(chainPath)
	if err != nil {
		return "", fmt.Errorf("chain: %w", err)
	}
	var raw [][]byte
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		raw = append(raw, block.Bytes)
	}
	if len(raw) == 0 {
		return "", errors.New("chain: no PEM certificate")
	}
	id, _, err := x509svid.ParseAndVerify(raw, bundle)
	if err != nil {
		return "", err
	}
	return id.String(), nil
}
