package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
)

// maxResponse bounds what the CLI reads from the server, so a wrong -server
// cannot stream an unbounded body into memory.
const maxResponse = 8 << 20

// refusal is a non-2xx answer. It keeps the server's stable error code and
// message, because those are what an operator acts on; a transport failure is a
// separate error so the two are never confused.
type refusal struct {
	status  int
	code    string
	message string
}

func (r refusal) Error() string {
	switch {
	case r.code != "" && r.message != "":
		return fmt.Sprintf("the server refused the request (%d %s): %s", r.status, r.code, r.message)
	case r.code != "":
		return fmt.Sprintf("the server refused the request (%d %s)", r.status, r.code)
	default:
		return fmt.Sprintf("the server answered %d %s", r.status, http.StatusText(r.status))
	}
}

// unauthorized reports a refused sign-in, so the caller can add the hint that
// saves an operator from thinking the account has no permissions.
func (r refusal) unauthorized() bool { return r.status == http.StatusUnauthorized }

// apiClient is the operator API client. It is stateless: every command sends one
// request with the account's Basic credentials over the same TLS connection.
type apiClient struct {
	base     string
	user     string
	password string
	http     *http.Client
}

func newClient(cfg config, password string) (*apiClient, error) {
	u, err := url.Parse(cfg.server)
	if err != nil {
		return nil, usagef("server %q is not a URL: %v", cfg.server, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, usagef("server %q must start with http:// or https://", cfg.server)
	}
	if u.Host == "" {
		return nil, usagef("server %q names no host", cfg.server)
	}
	if u.Scheme == "http" && !loopbackHost(u.Hostname()) {
		// Basic credentials are the account's password in clear text: a plain
		// http server on another host would hand it to anything on the path.
		return nil, usagef("server %q is plain http off loopback: operator credentials would cross the network in clear; use https", cfg.server)
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	if cfg.insecure {
		// The flag is named for what it does: it accepts any certificate, so it
		// is only for a development server whose certificate nobody trusts.
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // explicit development flag
	}
	if cfg.ca != "" {
		pem, err := os.ReadFile(cfg.ca)
		if err != nil {
			return nil, usagef("reading -ca %s: %v", cfg.ca, err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, usagef("-ca %s holds no PEM certificate", cfg.ca)
		}
		if transport.TLSClientConfig == nil {
			transport.TLSClientConfig = &tls.Config{}
		}
		transport.TLSClientConfig.RootCAs = pool
	}

	return &apiClient{
		base:     strings.TrimRight(cfg.server, "/"),
		user:     cfg.user,
		password: password,
		http:     &http.Client{Timeout: cfg.timeout, Transport: transport},
	}, nil
}

// get sends a read and decodes the answer into out.
func (c *apiClient) get(path string, out any) ([]byte, error) {
	return c.do(http.MethodGet, path, nil, out)
}

// post sends one mutation and decodes the answer into out.
func (c *apiClient) post(path string, body, out any) ([]byte, error) {
	return c.do(http.MethodPost, path, body, out)
}

func (c *apiClient) do(method, path string, body, out any) ([]byte, error) {
	var payload io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("encoding the request: %w", err)
		}
		payload = bytes.NewReader(encoded)
	}
	req, err := http.NewRequest(method, c.base+path, payload)
	if err != nil {
		return nil, fmt.Errorf("building the request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.SetBasicAuth(c.user, c.password)

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return nil, fmt.Errorf("reading the answer: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return raw, decodeRefusal(resp.StatusCode, raw)
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return raw, fmt.Errorf("the server answered with something that is not the expected JSON: %w", err)
		}
	}
	return raw, nil
}

// decodeRefusal reads the protocol's error body, which names the reason in a
// stable code the operator can search for.
func decodeRefusal(status int, raw []byte) error {
	answer := struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}{}
	if err := json.Unmarshal(raw, &answer); err != nil || answer.Error == "" {
		return refusal{status: status}
	}
	return refusal{status: status, code: answer.Error, message: answer.Message}
}

// printJSON writes the server's answer unchanged for a script to read.
func printJSON(w io.Writer, raw []byte) error {
	var indented bytes.Buffer
	if err := json.Indent(&indented, bytes.TrimSpace(raw), "", "  "); err != nil {
		_, err := w.Write(raw)
		return err
	}
	_, err := fmt.Fprintln(w, indented.String())
	return err
}

// loopbackHost reports a host whose traffic never leaves the machine, where a
// plain http development server cannot expose the password to the network.
func loopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// isUnauthorized reports a refused sign-in, so the caller can print the hint
// rather than leave a bare 401.
func isUnauthorized(err error) bool {
	var refused refusal
	return errors.As(err, &refused) && refused.unauthorized()
}
