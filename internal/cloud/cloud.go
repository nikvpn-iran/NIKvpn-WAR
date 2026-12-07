// Package cloud builds private, offline deployment archives for fixed-upstream
// HTTP relays. Build never contacts an upstream or deploys infrastructure.
package cloud

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Request selects one deployment target. Upstream is an administrator-controlled
// HTTPS origin with an optional fixed base path, but without a query or fragment.
// Path is the public HTTP relay prefix. PublicURL is optional deployment metadata.
// AuthKey must contain 16-256 cryptographically random base64url characters; Build
// validates its alphabet and length, not the quality of its randomness.
type Request struct {
	Provider  string `json:"provider"`
	Upstream  string `json:"upstream"`
	PublicURL string `json:"publicUrl"`
	Path      string `json:"path"`
	AuthKey   string `json:"authKey"`
}

type Provider struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Notes       string `json:"notes"`
}

// Providers returns a fresh, non-nil catalog. These are HTTP relay templates,
// not additional tunnel protocols or evidence of working connectivity.
func Providers() []Provider {
	return []Provider{
		{
			ID: "cloudflare-workers", Name: "Cloudflare Workers",
			Description: "Fixed HTTPS upstream relay using Workers fetch and ReadableStream bodies.",
			Notes:       "Requires x-relay-key. No CONNECT, WebSocket, TCP or UDP proxy. Platform CPU, memory, subrequest, request-size and account quotas apply; test XHTTP mode and transfer behavior.",
		},
		{
			ID: "vercel", Name: "Vercel Node.js",
			Description: "Fixed HTTPS upstream relay using Node.js https and streaming pipes.",
			Notes:       "Requires x-relay-key. Configured maximum invocation duration is 60 seconds, subject to plan limits. Vercel ingress can buffer and limit request bodies; Node pipes do not remove these limits.",
		},
		{
			ID: "netlify-edge", Name: "Netlify Edge Functions",
			Description: "Fixed HTTPS upstream relay using the Edge fetch API and streaming responses.",
			Notes:       "Requires x-relay-key. Edge execution, idle timeout, body-size, memory and account limits apply. Platform buffering and XHTTP mode compatibility require an actual deployment test.",
		},
		{
			ID: "php", Name: "PHP shared hosting",
			Description: "PHP cURL HTTPS relay with Apache .htaccess prefix mapping.",
			Notes:       "Requires PHP 8.1+, cURL, Apache 2.4 rewrite permission, and working external HTTPS egress. No root needed. Web server/PHP/FastCGI can buffer uploads and responses or enforce time limits; no arbitrary TCP/UDP.",
		},
		{
			ID: "google-apps-script", Name: "Google Apps Script / GooseRelayVPN",
			Description: "Opaque POST-body forwarder to an existing compatible GooseRelayVPN endpoint.",
			Notes:       "Not XHTTP or a streaming relay. Apps Script cannot inspect arbitrary incoming headers or preserve upstream status/custom response headers. Existing authenticated payload is mandatory; x-relay-key is not enforced here. UrlFetch quotas, execution time and response-size limits apply.",
		},
	}
}

type archiveFile struct {
	name string
	body string
}

// Build returns a ZIP containing deployment sources and a Persian README. Every
// entry has owner-only permissions and the archive is explicitly marked private:
// source files for HTTP relays contain AuthKey. The API serving this byte slice
// must require authentication and use Cache-Control: no-store.
func Build(req Request) ([]byte, error) {
	req, err := validate(req)
	if err != nil {
		return nil, err
	}
	files := []archiveFile{
		{"PRIVATE.txt", "PRIVATE DEPLOYMENT ARCHIVE — DO NOT PUBLISH OR COMMIT.\nHTTP relay source contains the x-relay-key secret. Google Apps Script instead requires authentication inside the existing opaque payload.\nDeploy only the provider source/config files described in README_FA.md. Keep this ZIP, metadata, and guides outside the public document root.\n"},
		{"README_FA.md", readme(req)},
	}
	metadata, err := json.MarshalIndent(struct {
		Provider        string `json:"provider"`
		Upstream        string `json:"upstream"`
		PublicURL       string `json:"publicUrl"`
		Path            string `json:"path"`
		Private         bool   `json:"private"`
		ContainsAuthKey bool   `json:"containsAuthKey"`
	}{req.Provider, req.Upstream, req.PublicURL, req.Path, true, req.Provider != "google-apps-script"}, "", "  ")
	if err != nil {
		return nil, errors.New("cloud: cannot encode deployment metadata")
	}
	files = append(files, archiveFile{"deployment.json", string(metadata) + "\n"})
	files = append(files, providerFiles(req)...)

	var buffer bytes.Buffer
	w := zip.NewWriter(&buffer)
	if err := w.SetComment("PRIVATE: deployment sources may contain x-relay-key; never publish this archive."); err != nil {
		return nil, err
	}
	for _, f := range files {
		header := &zip.FileHeader{Name: f.name, Method: zip.Deflate}
		header.SetMode(0o600)
		// A stable timestamp makes identical exports reproducible without putting
		// the local machine's time or timezone into deployment artifacts.
		header.SetModTime(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
		entry, err := w.CreateHeader(header)
		if err != nil {
			return nil, fmt.Errorf("cloud: create deployment archive: %w", err)
		}
		if _, err := entry.Write([]byte(f.body)); err != nil {
			return nil, fmt.Errorf("cloud: write deployment archive: %w", err)
		}
	}
	if err := w.Close(); err != nil {
		return nil, fmt.Errorf("cloud: finish deployment archive: %w", err)
	}
	return buffer.Bytes(), nil
}

func validate(req Request) (Request, error) {
	known := false
	for _, p := range Providers() {
		if req.Provider == p.ID {
			known = true
			break
		}
	}
	if !known {
		return Request{}, errors.New("cloud: unsupported provider")
	}
	if !safePath(req.Path, 256, false) {
		return Request{}, errors.New("cloud: path must be an absolute ASCII prefix, without query, percent escapes, repeated slashes or dot segments (maximum 256 characters)")
	}
	req.Path = trimPath(req.Path)
	upstream, err := validatedURL(req.Upstream)
	if err != nil {
		return Request{}, fmt.Errorf("cloud: upstream %w", err)
	}
	req.Upstream = upstream
	if req.PublicURL != "" {
		public, err := validatedURL(req.PublicURL)
		if err != nil {
			return Request{}, fmt.Errorf("cloud: publicUrl %w", err)
		}
		u, _ := url.Parse(public)
		if req.Provider != "google-apps-script" && u.Path != "" && u.Path != "/" && u.Path != req.Path {
			return Request{}, errors.New("cloud: publicUrl path must be empty or equal the configured relay path")
		}
		req.PublicURL = public
	}
	if len(req.AuthKey) < 16 || len(req.AuthKey) > 256 {
		return Request{}, errors.New("cloud: authKey must contain 16-256 random base64url characters")
	}
	for _, c := range []byte(req.AuthKey) {
		if !asciiAlnum(c) && c != '-' && c != '_' {
			return Request{}, errors.New("cloud: authKey must use only base64url characters (A-Z, a-z, 0-9, '-' and '_')")
		}
	}
	return req, nil
}

func validatedURL(raw string) (string, error) {
	if raw == "" || len(raw) > 2048 {
		return "", errors.New("must be an HTTPS URL of at most 2048 characters")
	}
	for _, c := range []byte(raw) {
		if c <= 0x20 || c >= 0x7f || c == '\\' {
			return "", errors.New("must not contain whitespace, control characters, backslashes or non-ASCII URL characters")
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Opaque != "" {
		return "", errors.New("must be an absolute HTTPS URL")
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(raw, "#%") {
		return "", errors.New("must not contain userinfo, query, fragment or percent escapes")
	}
	if !safePath(u.Path, 1024, true) {
		return "", errors.New("has an unsafe base path")
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || strings.HasSuffix(host, ".") {
		return "", errors.New("must use a public host without a trailing dot")
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if !publicIP(addr.Unmap()) {
			return "", errors.New("must not target a local, private or reserved IP address")
		}
	} else {
		// Reject legacy numeric IP spellings that URL implementations may
		// interpret as loopback/private addresses (127.1, 0x7f000001, etc.).
		if numericHost(host) || !dnsHost(host) {
			return "", errors.New("must use a public DNS name or globally routable IP literal")
		}
		for _, suffix := range []string{"localhost", "local", "localdomain", "internal", "home", "lan", "test", "invalid"} {
			if host == suffix || strings.HasSuffix(host, "."+suffix) {
				return "", errors.New("must not target a local or reserved DNS name")
			}
		}
	}
	port := u.Port()
	if strings.HasSuffix(u.Host, ":") {
		return "", errors.New("has an empty port")
	}
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return "", errors.New("has an invalid port")
		}
	}
	if strings.Contains(host, ":") {
		u.Host = "[" + host + "]"
	} else {
		u.Host = host
	}
	if port != "" {
		u.Host = net.JoinHostPort(host, port)
	}
	u.Path = trimPath(u.Path)
	u.RawPath = ""
	return u.String(), nil
}

func safePath(path string, max int, emptyOK bool) bool {
	if path == "" {
		return emptyOK
	}
	if len(path) > max || path[0] != '/' || strings.Contains(path, "//") {
		return false
	}
	for _, c := range []byte(path) {
		if !asciiAlnum(c) && c != '/' && c != '-' && c != '_' && c != '.' && c != '~' {
			return false
		}
	}
	for _, segment := range strings.Split(path, "/") {
		if segment == "." || segment == ".." {
			return false
		}
	}
	return true
}

func trimPath(path string) string {
	if path != "/" {
		return strings.TrimSuffix(path, "/")
	}
	return path
}

func asciiAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

func dnsHost(host string) bool {
	if len(host) > 253 || !strings.Contains(host, ".") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range []byte(label) {
			if !asciiAlnum(c) && c != '-' {
				return false
			}
		}
	}
	return true
}

func numericHost(host string) bool {
	parts := strings.Split(host, ".")
	for _, part := range parts {
		if part == "" {
			return false
		}
		base := 10
		if strings.HasPrefix(part, "0x") {
			base, part = 16, part[2:]
		}
		if part == "" {
			return false
		}
		for _, c := range []byte(part) {
			if c >= '0' && c <= '9' || base == 16 && c >= 'a' && c <= 'f' {
				continue
			}
			return false
		}
	}
	return true
}

var nonPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),
}

func publicIP(addr netip.Addr) bool {
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() {
		return false
	}
	for _, prefix := range nonPublic {
		if prefix.Contains(addr) {
			return false
		}
	}
	return true
}

func jsString(value string) string {
	b, _ := json.Marshal(value)
	return string(b)
}

func phpString(value string) string {
	return "'" + strings.NewReplacer("\\", "\\\\", "'", "\\'").Replace(value) + "'"
}
