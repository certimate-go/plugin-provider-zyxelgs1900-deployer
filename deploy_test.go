package main

import (
	"bytes"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"software.sslmate.com/src/go-pkcs12"
)

func TestDeployVerifiesNewTLSLeafAndSkipsRepeatedUpload(t *testing.T) {
	wanted := fixture(t)
	desired, err := tls.X509KeyPair([]byte(wanted.CertificatePEM), []byte(wanted.PrivateKeyPEM))
	if err != nil {
		t.Fatal(err)
	}
	old := fixture(t)
	original, err := tls.X509KeyPair([]byte(old.CertificatePEM), []byte(old.PrivateKeyPEM))
	if err != nil {
		t.Fatal(err)
	}
	var firmwareSupported, installed atomic.Bool
	var uploads, reboots atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			return
		}
		if r.URL.Path == "/cgi-bin/dispatcher.cgi" && r.URL.Query().Get("cmd") == "0.html" {
			if r.FormValue("login_chk") == "true" && r.FormValue("authId") == "fixture-auth" {
				http.SetCookie(w, &http.Cookie{Name: "HTTPS_XSSID", Value: "fixture-session", Secure: true})
				_, _ = io.WriteString(w, "OK")
				return
			}
			if r.FormValue("username") == "admin" && r.FormValue("password") != "" && r.FormValue("password") != "fixture-password" {
				_, _ = io.WriteString(w, "fixture-auth")
				return
			}
			w.WriteHeader(http.StatusForbidden)
			return
		}
		cookie, err := r.Cookie("HTTPS_XSSID")
		if err != nil || cookie.Value != "fixture-session" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/cgi-bin/dispatcher.cgi":
			switch r.URL.Query().Get("cmd") {
			case "12":
				version := "V2.70"
				if firmwareSupported.Load() {
					version = "V2.80"
				}
				_, _ = io.WriteString(w, "<tr><td>Model Name:</td><td>GS1900-24E</td></tr><tr><td>Firmware Version:</td><td>"+version+"(AAHK.0)</td></tr>")
			case "5914", "5888":
				_, _ = io.WriteString(w, `<input type="hidden" name="XSSID" value="fixture-form-token">`)
			case "":
				if r.FormValue("cmd") != "5889" || r.FormValue("XSSID") != "fixture-form-token" {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				reboots.Add(1)
				_, _ = io.WriteString(w, "Rebooting now...")
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		case "/cgi-bin/httpuploadcert.cgi":
			file, _, err := r.FormFile("http_file")
			if err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			defer file.Close()
			raw, err := io.ReadAll(file)
			if err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, leaf, _, err := pkcs12.DecodeChain(raw, r.FormValue("pwd"))
			if err != nil || !bytes.Equal(leaf.Raw, desired.Leaf.Raw) || r.FormValue("XSSID") != "fixture-form-token" {
				t.Error("wrong upload bundle or form token")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			uploads.Add(1)
			installed.Store(true)
			// Some switch firmware reports an HTTP error while changing the active certificate.
			w.WriteHeader(http.StatusBadRequest)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	server.TLS = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		cert := original
		if installed.Load() {
			cert = desired
		}
		return &tls.Config{Certificates: []tls.Certificate{cert}}, nil
	}}
	server.StartTLS()
	defer server.Close()
	req := fixtureRequest(t, &wanted, map[string]any{"serverUrl": server.URL, "password": "fixture-password"}, `{"reboot":true}`)
	_, err = (&deployer{}).Process(t.Context(), req, nil)
	if err == nil || !strings.Contains(err.Error(), "V2.80") || uploads.Load() != 0 {
		t.Fatalf("unsupported firmware should reject before upload: %v", err)
	}
	firmwareSupported.Store(true)
	for range 2 {
		res, err := (&deployer{}).Process(t.Context(), req, nil)
		if err != nil || res == nil || res.Deploy == nil {
			t.Fatalf("deploy error: %v", err)
		}
	}
	if uploads.Load() != 1 || reboots.Load() != 1 {
		t.Fatalf("expected one verified deployment and reboot, got %d and %d", uploads.Load(), reboots.Load())
	}
}
