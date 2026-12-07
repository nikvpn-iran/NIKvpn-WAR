// Package probe performs bounded, real network measurements. Only a verified
// HTTPS response obtained through an explicitly selected proxy is tunnel health.
package probe

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/nikvpn-iran/nikvpn-war/internal/model"
)

type Request struct {
	Kind      string
	ProfileID string
	Host      string
	Port      int
	Resolver  string
	Domain    string
	URL       string
	ProxyURL  string
	Timeout   time.Duration
}

const maxResponseBytes = 64 << 10

// Run never infers tunnel health from a TCP connection, a DNS reply, or a direct
// connection. Proxy DNS is resolved remotely for both CONNECT and SOCKS5.
func Run(ctx context.Context, req Request) model.ProbeResult {
	return run(ctx, req, nil)
}

func run(ctx context.Context, req Request, tlsConfig *tls.Config) model.ProbeResult {
	started := time.Now()
	id := make([]byte, 12)
	_, _ = rand.Read(id)
	result := model.ProbeResult{
		ID: hex.EncodeToString(id), ProfileID: req.ProfileID, Kind: req.Kind,
		Status: "failed", TestedAt: started.UTC().Format(time.RFC3339Nano), Vantage: "direct",
	}
	if req.ProxyURL != "" && (req.Kind == "https" || req.Kind == "http" || req.Kind == "profile") {
		result.Vantage = "tunnel"
	}
	if req.Timeout <= 0 {
		req.Timeout = 8 * time.Second
	}
	if req.Timeout > 30*time.Second {
		req.Timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, req.Timeout)
	defer cancel()
	var err error
	switch req.Kind {
	case "tcp":
		if !validHost(req.Host) || req.Port < 1 || req.Port > 65535 {
			err = errors.New("a valid host and port from 1 to 65535 are required")
			break
		}
		var conn net.Conn
		conn, err = (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(req.Host, strconv.Itoa(req.Port)))
		if err == nil {
			conn.Close()
			result.Status = "reachable"
			result.Message = "TCP reachable; application traffic and tunnel egress were not tested"
		}
	case "dns":
		result.Bytes, result.Message, err = dnsProbe(ctx, req.Resolver, req.Domain)
		if err == nil {
			result.Status = "reachable"
		}
	case "https", "http", "profile":
		if req.Kind == "profile" && req.ProxyURL == "" {
			err = errors.New("profile has no explicit HTTP or SOCKS5 proxy endpoint; no tunnel test was performed")
			break
		}
		result.Bytes, result.Status, result.Message, err = webProbe(ctx, req, tlsConfig)
	default:
		err = errors.New("unsupported probe kind")
	}
	result.LatencyMS = time.Since(started).Milliseconds()
	if err != nil {
		result.Status = "failed"
		result.Message = safeError(err, ctx)
	}
	return result
}

// safeError intentionally avoids serializing URL/network errors, which may
// contain proxy userinfo, subscription keys, or target query parameters.
func safeError(err error, ctx context.Context) string {
	if ctx.Err() != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return "probe timed out"
		}
		return "probe canceled"
	}
	var public *probeError
	if errors.As(err, &public) {
		return public.message
	}
	var certErr *tls.CertificateVerificationError
	if errors.As(err, &certErr) {
		return "TLS certificate verification failed"
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		if netErr.Timeout() {
			return "probe timed out"
		}
		return "network connection failed"
	}
	// Only these local validation errors have safe, fixed text.
	text := err.Error()
	for _, prefix := range []string{"a valid host", "profile has no", "unsupported probe", "DNS ", "invalid ", "proxy ", "HTTP ", "response ", "HTTPS "} {
		if strings.HasPrefix(text, prefix) && !strings.ContainsAny(text, "\r\n") {
			return text
		}
	}
	return "network probe failed"
}

type probeError struct{ message string }

func (e *probeError) Error() string { return e.message }
func problem(message string) error  { return &probeError{message} }

func webProbe(ctx context.Context, req Request, trustedTLS *tls.Config) (int64, string, string, error) {
	target := req.URL
	if target == "" {
		target = "https://www.gstatic.com/generate_204"
	}
	u, err := url.Parse(target)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil || !validHost(u.Hostname()) || u.Opaque != "" || u.Fragment != "" || len(target) > 4096 {
		return 0, "failed", "", problem("invalid HTTP(S) probe URL")
	}
	if u.Port() != "" {
		port, e := strconv.Atoi(u.Port())
		if e != nil || port < 1 || port > 65535 {
			return 0, "failed", "", problem("invalid probe URL port")
		}
	}
	proxyURL, err := parseProxy(req.ProxyURL)
	if err != nil {
		return 0, "failed", "", err
	}
	var transferred atomic.Int64
	transport := &http.Transport{
		Proxy: nil, DisableKeepAlives: true, DisableCompression: true,
		MaxResponseHeaderBytes: 16 << 10, TLSHandshakeTimeout: req.Timeout,
		ResponseHeaderTimeout: req.Timeout, ForceAttemptHTTP2: false,
		TLSClientConfig: verifiedTLS(trustedTLS, ""),
	}
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, req.Timeout)
		defer cancel()
		return dialThrough(ctx, address, proxyURL, &transferred, trustedTLS)
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(next *http.Request, previous []*http.Request) error {
			if len(previous) >= 3 {
				return problem("HTTP redirect limit exceeded")
			}
			if next.URL.Scheme != u.Scheme || next.URL.User != nil || !validHost(next.URL.Hostname()) {
				return problem("HTTP redirect changed security scheme or supplied credentials")
			}
			return nil
		},
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return 0, "failed", "", problem("invalid probe request")
	}
	httpReq.Header.Set("User-Agent", "nikvpn-war/0.1 connectivity-probe")
	httpReq.Header.Set("Cache-Control", "no-cache")
	httpReq.Header.Set("Range", "bytes=0-4095")
	httpReq.Header.Set("Accept-Encoding", "identity")
	response, err := client.Do(httpReq)
	if err != nil {
		return transferred.Load(), "failed", "", err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return transferred.Load(), "failed", "", problem(fmt.Sprintf("HTTP endpoint returned status %d", response.StatusCode))
	}
	n, err := io.Copy(io.Discard, io.LimitReader(response.Body, maxResponseBytes+1))
	if err != nil {
		return transferred.Load(), "failed", "", problem("response body was incomplete")
	}
	if n > maxResponseBytes {
		return transferred.Load(), "failed", "", problem("response exceeded the 64 KiB probe limit; choose a small connectivity endpoint")
	}
	if u.Scheme == "https" {
		if response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
			return transferred.Load(), "failed", "", problem("HTTPS did not supply a verified TLS certificate")
		}
		if proxyURL != nil {
			return transferred.Load(), "healthy", "verified HTTPS response through the selected proxy; egress succeeded for this target", nil
		}
		return transferred.Load(), "reachable", "verified HTTPS response over a direct connection; this is not tunnel health", nil
	}
	return transferred.Load(), "reachable", "HTTP application response received; TLS and tunnel health were not verified", nil
}

func verifiedTLS(base *tls.Config, host string) *tls.Config {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if base != nil {
		cfg = base.Clone()
	}
	cfg.InsecureSkipVerify = false
	if cfg.MinVersion < tls.VersionTLS12 {
		cfg.MinVersion = tls.VersionTLS12
	}
	if host != "" {
		cfg.ServerName = host
	}
	return cfg
}

func validHost(host string) bool {
	if ip := net.ParseIP(host); ip != nil {
		return true
	}
	return validDomain(host)
}

func validDomain(domain string) bool {
	domain = strings.TrimSuffix(domain, ".")
	if len(domain) == 0 || len(domain) > 253 {
		return false
	}
	for _, label := range strings.Split(domain, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}
