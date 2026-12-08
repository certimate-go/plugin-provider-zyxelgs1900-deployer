package main

import (
	"context"
	"crypto/tls"
	"embed"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/certimate-go/certimate/pkg/plugin"
	githubplugin "github.com/hashicorp/go-plugin"
)

const provider = "zyxelgs1900"

//go:embed schema
var schema embed.FS

type deployer struct{ plugin.NoopFinalizer }

func main() {
	githubplugin.Serve(plugin.ServeConfig(&deployer{}))
}

func (*deployer) GetMetadata(context.Context) (*plugin.Metadata, error) {
	const displayName = "plugin." + provider + ".name"
	return &plugin.Metadata{
		ProviderType: provider, AccessProviderType: provider,
		ProtocolVersion: plugin.ProtocolVersion, Capability: plugin.CapabilityDeploy,
		Category: "other", DisplayNameKey: displayName, AccessDisplayNameKey: displayName,
	}, nil
}

func (*deployer) GetConfigSchema(context.Context) (*plugin.ConfigSchema, error) {
	cfg, err := plugin.LoadProviderSchema(schema)
	if err != nil {
		return nil, err
	}
	access, err := plugin.LoadAccessSchema(schema)
	if err != nil {
		return nil, err
	}
	locales, err := plugin.LoadI18n(schema)
	if err != nil {
		return nil, err
	}
	return &plugin.ConfigSchema{AccessSchemaJSON: access, ProviderSchemaJSON: cfg, I18n: locales}, nil
}

func (*deployer) Process(ctx context.Context, req *plugin.Request, logger *slog.Logger) (*plugin.Result, error) {
	if req == nil || req.Deploy == nil {
		return nil, errors.New("missing deploy payload")
	}
	var credentials accessConfig
	if err := json.Unmarshal([]byte(req.AccessConfigJSON), &credentials); err != nil {
		return nil, errors.New("invalid access configuration")
	}
	var options deployConfig
	if raw := strings.TrimSpace(req.ExtendedConfigJSON); raw != "" {
		if err := json.Unmarshal([]byte(raw), &options); err != nil {
			return nil, errors.New("invalid deployment configuration")
		}
	}
	endpoint, err := url.Parse(strings.TrimSpace(credentials.ServerURL))
	if err != nil || endpoint.Scheme != "https" || endpoint.Hostname() == "" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" || (endpoint.Path != "" && endpoint.Path != "/") {
		return nil, errors.New("server URL must be an HTTPS origin")
	}
	cert, err := tls.X509KeyPair([]byte(req.Deploy.CertificatePEM), []byte(req.Deploy.PrivateKeyPEM))
	if err != nil {
		return nil, errors.New("invalid certificate or key pair")
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: credentials.AllowInsecureConnections}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	if err := deploy(ctx, client, endpoint, credentials, options, cert, *req.Deploy, logger); err != nil {
		return nil, err
	}
	return &plugin.Result{Deploy: &plugin.DeployResult{ExtendedDataJSON: "{}"}}, nil
}
