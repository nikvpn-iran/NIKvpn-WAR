// Package panelbridge reads authenticated 3X-UI inventory. 3X-UI remains the
// owner of Xray: this package never changes inbounds or controls a process.
package panelbridge

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	inspectionTimeout = 20 * time.Second
	requestTimeout    = 8 * time.Second
	maxResponseBytes  = 4 << 20
	maxSmallBytes     = 64 << 10
	maxStatusBytes    = 256 << 10
	maxInbounds       = 10000
	maxClients        = 50000
)

var errRedirect = errors.New("3X-UI redirected the request; use its exact base URL")

// Request contains transient manager credentials. BaseURL must include the
// configured webBasePath, for example https://panel.example/secret-prefix/.
// This package neither persists nor logs this value or the credentials.
type Request struct {
	BaseURL       string `json:"baseUrl"`
	Username      string `json:"username"`
	Password      string `json:"password"`
	TwoFactorCode string `json:"twoFactorCode"`
}

// Report is inventory, not evidence of tunnel or Internet connectivity.
type Report struct {
	// Version is the panelVersion supplied by newer 3X-UI status endpoints.
	// It is omitted for older panels; it is never inferred from Xray's version.
	Version  string    `json:"version,omitempty"`
	Inbounds []Inbound `json:"inbounds"`
}

// Inbound contains only summary fields. TotalBytes is 3X-UI's configured
// traffic limit (zero means unlimited), not UploadBytes + DownloadBytes.
// ClientCount counts configured clients/accounts/peers, not online clients.
type Inbound struct {
	ID            int    `json:"id"`
	Remark        string `json:"remark"`
	Protocol      string `json:"protocol"`
	Listen        string `json:"listen"`
	Port          int    `json:"port"`
	Enabled       bool   `json:"enabled"`
	UploadBytes   int64  `json:"uploadBytes"`
	DownloadBytes int64  `json:"downloadBytes"`
	TotalBytes    int64  `json:"totalBytes"`
	ClientCount   int    `json:"clientCount"`
}

type connection struct {
	base   *url.URL
	client *http.Client
	csrf   string
}

type envelope struct {
	Success *bool           `json:"success"`
	Obj     json.RawMessage `json:"obj"`
}

// Inspect logs in once with a fresh cookie jar and returns an inbound summary.
// Remote HTTPS uses the system trust store with certificate verification.
// Plain HTTP is accepted only for literal loopback IPs, for SSH forwarding.
// No redirects or environment proxies are used. Every failure is sanitized:
// raw remote messages, request URLs, credentials and settings never enter errors.
func Inspect(ctx context.Context, req Request) (Report, error) {
	empty := Report{Inbounds: []Inbound{}}
	if ctx == nil {
		return empty, errors.New("3X-UI inspection requires a context")
	}
	base, err := validateRequest(req)
	if err != nil {
		return empty, err
	}
	ctx, cancel := context.WithTimeout(ctx, inspectionTimeout)
	defer cancel()
	jar, err := cookiejar.New(nil)
	if err != nil {
		return empty, errors.New("3X-UI session initialization failed")
	}
	transport := &http.Transport{
		Proxy:                  nil,
		DialContext:            (&net.Dialer{Timeout: 4 * time.Second, KeepAlive: 15 * time.Second}).DialContext,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:    4 * time.Second,
		ResponseHeaderTimeout:  5 * time.Second,
		IdleConnTimeout:        10 * time.Second,
		MaxResponseHeaderBytes: 32 << 10,
		MaxConnsPerHost:        1,
		MaxIdleConns:           1,
		MaxIdleConnsPerHost:    1,
		DisableCompression:     true,
	}
	defer transport.CloseIdleConnections()
	c := connection{base: base, client: &http.Client{
		Transport: transport,
		Jar:       jar,
		Timeout:   requestTimeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			// Reject even same-origin redirects: only fixed read-only routes may
			// be requested, including on older panels with unsafe GET handlers.
			return errRedirect
		},
	}}
	if err := c.prepareCSRF(ctx); err != nil {
		return empty, err
	}
	form := url.Values{
		"username":      {req.Username},
		"password":      {req.Password},
		"twoFactorCode": {req.TwoFactorCode},
	}
	login, status, err := c.call(ctx, http.MethodPost, "login", form, maxSmallBytes)
	if err != nil {
		return empty, err
	}
	if !successfulHTTP(status) {
		return empty, httpFailure("login", status)
	}
	if err := decodeEnvelope(login, nil); err != nil {
		return empty, errors.New("3X-UI login failed or returned an invalid response; check credentials and two-factor code")
	}
	// Newer panels can rotate session state at login. Fetch the token again
	// only when this panel advertised CSRF support before authentication.
	if c.csrf != "" {
		if err := c.prepareCSRF(ctx); err != nil {
			return empty, err
		}
	}
	body, status, err := c.call(ctx, http.MethodGet, "panel/api/inbounds/list", nil, maxResponseBytes)
	if err != nil {
		return empty, err
	}
	if !successfulHTTP(status) {
		return empty, httpFailure("inbound inventory", status)
	}
	inbounds, err := decodeInbounds(body)
	if err != nil {
		return empty, err
	}
	version, err := c.panelVersion(ctx)
	if err != nil {
		return empty, err
	}
	return Report{Version: version, Inbounds: inbounds}, nil
}

func validateRequest(req Request) (*url.URL, error) {
	invalid := errors.New("3X-UI base URL must be HTTPS with its configured base path, without user information, query or fragment")
	if req.BaseURL == "" || len(req.BaseURL) > 4096 || strings.TrimSpace(req.BaseURL) != req.BaseURL {
		return nil, invalid
	}
	u, err := url.Parse(req.BaseURL)
	if err != nil || u.Opaque != "" || u.Host == "" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || strings.Contains(req.BaseURL, "#") {
		return nil, invalid
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return nil, invalid
	}
	if u.Scheme == "http" {
		ip, err := netip.ParseAddr(u.Hostname())
		if err != nil || ip.Zone() != "" || !ip.Unmap().IsLoopback() {
			return nil, errors.New("3X-UI plaintext HTTP is allowed only for a literal loopback IP used for SSH forwarding")
		}
	}
	if strings.HasSuffix(u.Host, ":") {
		return nil, invalid
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return nil, invalid
		}
	}
	if strings.Contains(u.Path, "\\") || strings.ContainsFunc(u.Path, unicode.IsControl) {
		return nil, invalid
	}
	for _, segment := range strings.Split(u.Path, "/") {
		if segment == "." || segment == ".." {
			return nil, invalid
		}
	}
	if u.Path == "" {
		u.Path = "/"
	} else if !strings.HasSuffix(u.Path, "/") {
		u.Path += "/"
		if u.RawPath != "" {
			u.RawPath += "/"
		}
	}
	if req.Username == "" || req.Password == "" || len(req.Username) > 512 || len(req.Password) > 2048 || len(req.TwoFactorCode) > 64 {
		return nil, errors.New("3X-UI username and password are required and credentials must fit the supported size limits")
	}
	return u, nil
}

func (c *connection) call(ctx context.Context, method, route string, form url.Values, limit int64) ([]byte, int, error) {
	u := *c.base
	u.Path += route
	if u.RawPath != "" {
		u.RawPath += route
	}
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, 0, errors.New("3X-UI request could not be constructed")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "nikvpn-war/3X-UI-read-only")
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if c.csrf != "" {
		req.Header.Set("X-CSRF-Token", c.csrf)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, 0, safeRequestError(ctx, err)
	}
	defer resp.Body.Close()
	// Error bodies are discarded without parsing or reflecting their content.
	if !successfulHTTP(resp.StatusCode) {
		return nil, resp.StatusCode, nil
	}
	if resp.ContentLength > limit {
		return nil, 0, errors.New("3X-UI response exceeds the supported size limit")
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, 0, safeRequestError(ctx, err)
	}
	if int64(len(data)) > limit {
		return nil, 0, errors.New("3X-UI response exceeds the supported size limit")
	}
	return data, resp.StatusCode, nil
}

func (c *connection) prepareCSRF(ctx context.Context) error {
	body, status, err := c.call(ctx, http.MethodGet, "csrf-token", nil, maxSmallBytes)
	if err != nil {
		return err
	}
	if status == http.StatusNotFound || status == http.StatusMethodNotAllowed {
		if c.csrf != "" {
			return errors.New("3X-UI CSRF session changed unexpectedly")
		}
		return nil
	}
	if !successfulHTTP(status) {
		return httpFailure("CSRF session", status)
	}
	var token string
	if decodeEnvelope(body, &token) != nil || token == "" || len(token) > 256 || strings.ContainsFunc(token, unicode.IsControl) {
		return errors.New("3X-UI returned an invalid CSRF session response")
	}
	c.csrf = token
	return nil
}

func (c *connection) panelVersion(ctx context.Context) (string, error) {
	// v2.5.3 uses the first route; v2.8.1 and current upstream use the second.
	// Only 404/405 permit fallback; auth or malformed responses are failures.
	for _, endpoint := range []struct{ method, route string }{
		{http.MethodPost, "server/status"},
		{http.MethodGet, "panel/api/server/status"},
	} {
		body, status, err := c.call(ctx, endpoint.method, endpoint.route, nil, maxStatusBytes)
		if err != nil {
			return "", err
		}
		if status == http.StatusNotFound || status == http.StatusMethodNotAllowed {
			continue
		}
		if !successfulHTTP(status) {
			return "", httpFailure("server status", status)
		}
		var statusObj struct {
			PanelVersion string `json:"panelVersion"`
		}
		if decodeEnvelope(body, &statusObj) != nil || len(statusObj.PanelVersion) > 128 || strings.ContainsFunc(statusObj.PanelVersion, unicode.IsControl) {
			return "", errors.New("3X-UI returned an invalid server status response")
		}
		return statusObj.PanelVersion, nil
	}
	// Inventory remains useful on panels without a supported status endpoint.
	return "", nil
}

func decodeEnvelope(data []byte, target any) error {
	var response envelope
	if json.Unmarshal(data, &response) != nil || response.Success == nil || !*response.Success {
		return errors.New("3X-UI returned an unsuccessful or malformed response")
	}
	if target != nil {
		if len(response.Obj) == 0 || json.Unmarshal(response.Obj, target) != nil {
			return errors.New("3X-UI returned a malformed response object")
		}
	}
	return nil
}

func decodeInbounds(data []byte) ([]Inbound, error) {
	invalid := errors.New("3X-UI returned an invalid inbound inventory")
	var rows []struct {
		ID       int    `json:"id"`
		Remark   string `json:"remark"`
		Protocol string `json:"protocol"`
		Listen   string `json:"listen"`
		Port     *int   `json:"port"`
		Enable   *bool  `json:"enable"`
		Up       *int64 `json:"up"`
		Down     *int64 `json:"down"`
		Total    *int64 `json:"total"`
		Settings string `json:"settings"`
	}
	if decodeEnvelope(data, &rows) != nil || rows == nil || len(rows) > maxInbounds {
		return nil, invalid
	}
	result := make([]Inbound, 0, len(rows))
	seen := make(map[int]bool, len(rows))
	for _, row := range rows {
		if row.ID < 1 || seen[row.ID] || row.Port == nil || *row.Port < 0 || *row.Port > 65535 || row.Enable == nil || row.Up == nil || row.Down == nil || row.Total == nil || *row.Up < 0 || *row.Down < 0 || *row.Total < 0 || row.Protocol == "" || len(row.Protocol) > 64 || len(row.Remark) > 4096 || len(row.Listen) > 512 {
			return nil, invalid
		}
		count, err := countClients(row.Settings)
		if err != nil {
			return nil, invalid
		}
		seen[row.ID] = true
		result = append(result, Inbound{
			ID: row.ID, Remark: row.Remark, Protocol: row.Protocol,
			Listen: row.Listen, Port: *row.Port, Enabled: *row.Enable,
			UploadBytes: *row.Up, DownloadBytes: *row.Down, TotalBytes: *row.Total,
			ClientCount: count,
		})
	}
	return result, nil
}

func countClients(settings string) (int, error) {
	var cfg struct {
		Clients  json.RawMessage `json:"clients"`
		Accounts json.RawMessage `json:"accounts"`
		Peers    json.RawMessage `json:"peers"`
	}
	trimmed := bytes.TrimSpace([]byte(settings))
	if len(trimmed) == 0 || trimmed[0] != '{' || json.Unmarshal(trimmed, &cfg) != nil {
		return 0, errors.New("invalid settings")
	}
	for _, configured := range []json.RawMessage{cfg.Clients, cfg.Accounts, cfg.Peers} {
		if len(configured) == 0 || bytes.Equal(bytes.TrimSpace(configured), []byte("null")) {
			continue
		}
		var clients []json.RawMessage
		if json.Unmarshal(configured, &clients) != nil || len(clients) > maxClients {
			return 0, errors.New("invalid configured clients")
		}
		for _, client := range clients {
			if len(client) == 0 || client[0] != '{' {
				return 0, errors.New("invalid configured client")
			}
		}
		return len(clients), nil
	}
	return 0, nil
}

func safeRequestError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return fmt.Errorf("3X-UI request stopped: %w", ctx.Err())
	}
	if errors.Is(err, errRedirect) {
		return errRedirect
	}
	var certErr *tls.CertificateVerificationError
	if errors.As(err, &certErr) {
		return errors.New("3X-UI TLS certificate verification failed")
	}
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		return fmt.Errorf("3X-UI request timed out: %w", context.DeadlineExceeded)
	}
	return errors.New("3X-UI request failed; check the address, connection and TLS certificate")
}

func successfulHTTP(status int) bool { return status >= 200 && status < 300 }

func httpFailure(operation string, status int) error {
	return fmt.Errorf("3X-UI %s failed (HTTP %d)", operation, status)
}
