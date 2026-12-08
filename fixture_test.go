package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/certimate-go/certimate/pkg/plugin"
)

func fixture(t *testing.T) plugin.DeployPayload {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	leaf := x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: "fixture.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"fixture.example"},
	}
	raw, err := x509.CreateCertificate(rand.Reader, &leaf, &leaf, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return plugin.DeployPayload{
		CertificatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw})),
		PrivateKeyPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})),
	}
}

func fixtureRequest(t *testing.T, payload *plugin.DeployPayload, access map[string]any, options string) *plugin.Request {
	t.Helper()
	access["allowInsecureConnections"] = true
	raw, err := json.Marshal(access)
	if err != nil {
		t.Fatal(err)
	}
	return &plugin.Request{Capability: plugin.CapabilityDeploy, Deploy: payload, AccessConfigJSON: string(raw), ExtendedConfigJSON: options}
}
