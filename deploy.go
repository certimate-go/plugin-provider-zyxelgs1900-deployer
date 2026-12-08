package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/certimate-go/certimate/pkg/plugin"
	"software.sslmate.com/src/go-pkcs12"
)

type accessConfig struct {
	ServerURL                string `json:"serverUrl"`
	Username                 string `json:"username"`
	Password                 string `json:"password"`
	AllowInsecureConnections bool   `json:"allowInsecureConnections"`
}

type deployConfig struct {
	Reboot bool `json:"reboot"`
}

type webSession struct {
	client *http.Client
	origin *url.URL
	cookie *http.Cookie
}

var (
	modelPattern    = regexp.MustCompile(`(?is)model\s+name\s*:\s*</td>\s*<td[^>]*>\s*(GS1900-[^\s<]+)`)
	firmwarePattern = regexp.MustCompile(`(?is)firmware\s+version\s*:\s*</td>\s*<td[^>]*>\s*v([0-9]+)\.([0-9]+)`)
	csrfPattern     = regexp.MustCompile(`(?i)name\s*=\s*["']XSSID["']\s+value\s*=\s*["']([^"']+)["']`)
)

func deploy(ctx context.Context, client *http.Client, endpoint *url.URL, credentials accessConfig, options deployConfig, cert tls.Certificate, _ plugin.DeployPayload, _ *slog.Logger) error {
	if credentials.Password == "" {
		return errors.New("Zyxel administrator password is required")
	}
	if credentials.Username == "" {
		credentials.Username = "admin"
	}
	if _, ok := cert.PrivateKey.(*rsa.PrivateKey); !ok {
		return errors.New("Zyxel GS1900 certificate import requires an RSA private key")
	}

	session := webSession{client: client, origin: endpoint}
	matches, err := session.servesCertificate(ctx, cert.Leaf.Raw)
	if err != nil {
		return fmt.Errorf("read current Zyxel HTTPS certificate: %w", err)
	}
	if matches {
		return nil
	}

	if err := session.login(ctx, credentials.Username, credentials.Password); err != nil {
		return err
	}
	if err := session.checkFirmware(ctx); err != nil {
		return err
	}
	if err := session.upload(ctx, cert); err != nil {
		return err
	}
	if options.Reboot {
		if err := session.reboot(ctx); err != nil {
			return fmt.Errorf("certificate installed but Zyxel switch reboot was not confirmed: %w", err)
		}
	}
	return nil
}

func (s *webSession) login(ctx context.Context, username, password string) error {
	encoded, err := encodePassword(password)
	if err != nil {
		return err
	}
	loginURL := s.dispatch("0.html")
	form := url.Values{"username": {username}, "password": {encoded}, "login": {"true"}}
	data, _, err := s.form(ctx, loginURL, form)
	if err != nil {
		return fmt.Errorf("begin Zyxel login: %w", err)
	}
	authID := strings.TrimSpace(string(data))
	if authID == "" || len(authID) > 512 || strings.ContainsAny(authID, "<>\r\n") {
		return errors.New("Zyxel login did not return an authentication identifier")
	}
	data, cookies, err := s.form(ctx, loginURL, url.Values{"authId": {authID}, "login_chk": {"true"}})
	if err != nil {
		return fmt.Errorf("complete Zyxel login: %w", err)
	}
	if strings.TrimSpace(string(data)) != "OK" {
		return errors.New("Zyxel login rejected the credentials")
	}
	for _, cookie := range cookies {
		if cookie.Name == "HTTPS_XSSID" && cookie.Value != "" {
			s.cookie = cookie
			return nil
		}
	}
	return errors.New("Zyxel login response is missing the session cookie")
}

func (s *webSession) checkFirmware(ctx context.Context) error {
	data, _, err := s.request(ctx, http.MethodGet, s.dispatch("12"), "", nil, s.cookie)
	if err != nil {
		return fmt.Errorf("read Zyxel switch information: %w", err)
	}
	if !modelPattern.Match(data) {
		return errors.New("device did not report a Zyxel GS1900 model")
	}
	version := firmwarePattern.FindSubmatch(data)
	if len(version) != 3 {
		return errors.New("could not identify Zyxel switch firmware")
	}
	major, errMajor := strconv.Atoi(string(version[1]))
	minor, errMinor := strconv.Atoi(string(version[2]))
	if errMajor != nil || errMinor != nil || major < 2 || (major == 2 && minor < 80) {
		return errors.New("Zyxel GS1900 certificate import requires firmware V2.80 or later")
	}
	return nil
}

func (s *webSession) upload(ctx context.Context, cert tls.Certificate) error {
	csrf, err := s.formToken(ctx, "5914")
	if err != nil {
		return fmt.Errorf("open Zyxel certificate import: %w", err)
	}
	var secret [24]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return errors.New("could not generate PKCS#12 password")
	}
	password := hex.EncodeToString(secret[:])
	chain := make([]*x509.Certificate, 0, len(cert.Certificate)-1)
	for _, raw := range cert.Certificate[1:] {
		issuer, err := x509.ParseCertificate(raw)
		if err != nil {
			return errors.New("invalid issuer certificate")
		}
		chain = append(chain, issuer)
	}
	bundle, err := pkcs12.Modern2023.Encode(cert.PrivateKey, cert.Leaf, chain, password)
	if err != nil {
		return errors.New("could not encode the PKCS#12 bundle")
	}

	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	for _, field := range [][2]string{{"XSSID", csrf}, {"pwd", password}, {"cmd", "31"}, {"sysSubmit", "Import"}} {
		if err := form.WriteField(field[0], field[1]); err != nil {
			return errors.New("could not construct the Zyxel certificate import form")
		}
	}
	header := make(textproto.MIMEHeader)
	header.Set("Content-Disposition", `form-data; name="http_file"; filename="certificate.pfx"`)
	header.Set("Content-Type", "application/pkcs12")
	part, err := form.CreatePart(header)
	if err != nil {
		return errors.New("could not create the Zyxel certificate import attachment")
	}
	if _, err := part.Write(bundle); err != nil {
		return errors.New("could not write the Zyxel certificate import attachment")
	}
	if err := form.Close(); err != nil {
		return errors.New("could not close the Zyxel certificate import form")
	}

	// Some firmware closes the connection while activating the new certificate.
	// Confirm the new leaf over a fresh TLS handshake regardless of the upload response.
	address := s.origin.JoinPath("cgi-bin", "httpuploadcert.cgi")
	_, _, uploadErr := s.request(ctx, http.MethodPost, address, form.FormDataContentType(), &body, s.cookie)
	verification, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	for {
		probeCtx, stop := context.WithTimeout(verification, 3*time.Second)
		matches, _ := s.servesCertificate(probeCtx, cert.Leaf.Raw)
		stop()
		if matches {
			return nil
		}
		timer := time.NewTimer(time.Second)
		select {
		case <-verification.Done():
			timer.Stop()
			if uploadErr != nil {
				return fmt.Errorf("Zyxel switch did not activate the certificate after a failed upload: %w", uploadErr)
			}
			return fmt.Errorf("Zyxel switch did not activate the uploaded certificate: %w", verification.Err())
		case <-timer.C:
		}
	}
}

func (s *webSession) reboot(ctx context.Context) error {
	csrf, err := s.formToken(ctx, "5888")
	if err != nil {
		return err
	}
	data, _, err := s.form(ctx, s.dispatch(""), url.Values{"XSSID": {csrf}, "cmd": {"5889"}, "sysSubmit": {"Reboot"}})
	if err != nil {
		return err
	}
	if !bytes.Contains(data, []byte("Rebooting now")) {
		return errors.New("switch did not acknowledge reboot")
	}
	return nil
}

func (s *webSession) dispatch(command string) *url.URL {
	u := s.origin.JoinPath("cgi-bin", "dispatcher.cgi")
	if command != "" {
		u.RawQuery = url.Values{"cmd": {command}}.Encode()
	}
	return u
}

func (s *webSession) formToken(ctx context.Context, command string) (string, error) {
	data, _, err := s.request(ctx, http.MethodGet, s.dispatch(command), "", nil, s.cookie)
	if err != nil {
		return "", err
	}
	token := csrfPattern.FindSubmatch(data)
	if len(token) != 2 {
		return "", errors.New("switch management page did not contain a form token")
	}
	return html.UnescapeString(string(token[1])), nil
}

func (s *webSession) form(ctx context.Context, address *url.URL, data url.Values) ([]byte, []*http.Cookie, error) {
	return s.request(ctx, http.MethodPost, address, "application/x-www-form-urlencoded", strings.NewReader(data.Encode()), s.cookie)
}

func (s *webSession) request(ctx context.Context, method string, address *url.URL, contentType string, body io.Reader, cookie *http.Cookie) ([]byte, []*http.Cookie, error) {
	req, err := http.NewRequestWithContext(ctx, method, address.String(), body)
	if err != nil {
		return nil, nil, errors.New("could not create Zyxel request")
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, nil, fmt.Errorf("Zyxel web interface rejected the request (HTTP %d)", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	return data, resp.Cookies(), err
}

func (s *webSession) servesCertificate(ctx context.Context, der []byte) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.origin.String(), nil)
	if err != nil {
		return false, err
	}
	s.client.CloseIdleConnections()
	req.Close = true
	resp, err := s.client.Do(req)
	if err != nil {
		return false, err
	}
	resp.Body.Close()
	return resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 && bytes.Equal(resp.TLS.PeerCertificates[0].Raw, der), nil
}

func encodePassword(password string) (string, error) {
	chars := []rune(password)
	length := len(chars)
	if length == 0 || length > 64 {
		return "", errors.New("Zyxel password must be between 1 and 64 characters")
	}
	const alphabet = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	var random [321]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", errors.New("could not encode Zyxel password")
	}
	var encoded strings.Builder
	left := length
	for position := 1; position <= 321-left; position++ {
		switch {
		case position%5 == 0 && left > 0:
			left--
			encoded.WriteRune(chars[left])
		case position == 123:
			encoded.WriteByte(byte('0' + length/10))
		case position == 289:
			encoded.WriteByte(byte('0' + length%10))
		default:
			encoded.WriteByte(alphabet[int(random[position-1])%len(alphabet)])
		}
	}
	return encoded.String(), nil
}
