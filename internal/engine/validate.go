package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"

	"github.com/nikvpn-iran/nikvpn-war/internal/model"
)

const maxConfigSize = 1 << 20
const defaultLocalPort = 10808

// Validate checks persisted profile fields without launching anything or
// resolving names. Engine-specific generation also checks required parameters.
func Validate(p model.Profile) error {
	if strings.TrimSpace(p.Name) == "" || len(p.Name) > 200 || hasControl(p.Name) {
		return errors.New("profile name is required, at most 200 bytes, without control characters")
	}
	if len(p.ID) > 128 || hasControl(p.ID) {
		return errors.New("invalid profile ID")
	}
	if _, ok := findEngine(p.Engine); !ok {
		return errors.New("unknown engine")
	}
	if p.Role != "" && p.Role != "client" && p.Role != "server" {
		return errors.New("role must be client or server")
	}
	if p.Port < 0 || p.Port > 65535 || p.LocalPort < 0 || p.LocalPort > 65535 {
		return errors.New("ports must be between 1 and 65535, or 0 when unspecified")
	}
	if p.Host != "" && !validHost(p.Host) {
		return errors.New("host must be an IP address or ASCII domain; use punycode for international names")
	}
	if p.Domain != "" && !validDomain(p.Domain) {
		return errors.New("domain must be a valid ASCII domain")
	}
	if len(p.Resolvers) > 32 {
		return errors.New("at most 32 explicit resolvers are allowed; CIDR scanning is not supported")
	}
	for _, resolver := range p.Resolvers {
		if _, _, _, err := resolverEndpoint(resolver); err != nil {
			return err
		}
	}
	if len(p.Secret) > 8192 || len(p.PublicKey) > 8192 || hasControl(p.Secret) || hasControl(p.PublicKey) {
		return errors.New("secret/key is too long or contains control characters")
	}
	if len(p.URI) > 16384 || hasControl(p.URI) || len(p.Config) > maxConfigSize {
		return errors.New("imported link or configuration exceeds its size limit or contains invalid controls")
	}
	if p.BinaryPath != "" && (!filepath.IsAbs(p.BinaryPath) || hasControl(p.BinaryPath) || len(p.BinaryPath) > 4096) {
		return errors.New("binaryPath must be an explicit absolute local file path")
	}
	if p.ProxyURL != "" {
		if _, err := proxyURL(p.ProxyURL); err != nil {
			return err
		}
	}
	if p.TargetURL != "" {
		u, err := url.Parse(p.TargetURL)
		if err != nil || len(p.TargetURL) > 4096 || (u.Scheme != "http" && u.Scheme != "https") || !validHost(u.Hostname()) || u.User != nil || hasControl(p.TargetURL) {
			return errors.New("targetUrl must be an HTTP(S) URL without credentials")
		}
	}
	if (canonical(p.Engine) == "xray" || canonical(p.Engine) == "local") && p.Config != "" {
		_, err := nativeXray(p.Config)
		return err
	}
	return nil
}

func hasControl(text string) bool {
	for _, c := range text {
		if unicode.IsControl(c) {
			return true
		}
	}
	return false
}

func validHost(host string) bool {
	return net.ParseIP(host) != nil || validDomain(host)
}

func validDomain(domain string) bool {
	domain = strings.TrimSuffix(domain, ".")
	if domain == "" || len(domain) > 253 {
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

// resolverEndpoint recognizes one endpoint, never a shell argument or range.
// method is one of udp, doh and dot; address is suitable as one argv value.
func resolverEndpoint(raw string) (method, address, host string, err error) {
	if len(raw) == 0 || len(raw) > 2048 || hasControl(raw) || strings.TrimSpace(raw) != raw {
		return "", "", "", errors.New("invalid resolver endpoint")
	}
	if strings.HasPrefix(raw, "https://") {
		u, e := url.Parse(raw)
		if e != nil || !validHost(u.Hostname()) || u.User != nil || u.Fragment != "" {
			return "", "", "", errors.New("invalid DoH resolver URL")
		}
		if u.Port() != "" && !validPortText(u.Port()) {
			return "", "", "", errors.New("invalid DoH resolver port")
		}
		return "doh", raw, u.Hostname(), nil
	}
	method = "udp"
	if strings.HasPrefix(raw, "tls://") || strings.HasPrefix(raw, "dot://") {
		method = "dot"
		raw = raw[strings.Index(raw, "://")+3:]
	}
	host, port, e := net.SplitHostPort(raw)
	if e != nil {
		host = strings.Trim(raw, "[]")
		port = "53"
		if method == "dot" {
			port = "853"
		}
	}
	if !validHost(host) || !validPortText(port) || strings.ContainsAny(host, "/\\") {
		return "", "", "", errors.New("resolver must be one IP/domain endpoint, an HTTPS DoH URL, or tls://host:853")
	}
	return method, net.JoinHostPort(host, port), host, nil
}

func validPortText(raw string) bool {
	port, err := strconv.Atoi(raw)
	return err == nil && port > 0 && port <= 65535
}

func localPort(p model.Profile) int {
	if p.LocalPort == 0 {
		return defaultLocalPort
	}
	return p.LocalPort
}

func requireEndpoint(p model.Profile) error {
	if !validHost(p.Host) || p.Port < 1 || p.Port > 65535 {
		return errors.New("a valid remote host and port are required")
	}
	return nil
}

func proxyURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || len(raw) > 2048 || hasControl(raw) || !validHost(u.Hostname()) || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || u.Path != "" && u.Path != "/" {
		return nil, errors.New("invalid proxyUrl")
	}
	switch u.Scheme {
	case "http", "https", "socks5", "socks5h":
	default:
		return nil, errors.New("proxyUrl must use http, https, socks5 or socks5h")
	}
	if u.Port() != "" && !validPortText(u.Port()) {
		return nil, errors.New("invalid proxyUrl port")
	}
	if u.User != nil {
		password, _ := u.User.Password()
		if hasControl(u.User.Username()+password) || len(u.User.Username()) > 255 || len(password) > 255 {
			return nil, errors.New("invalid proxy credentials")
		}
	}
	return u, nil
}

// ProfileProxyURL identifies an actual proxy protocol, never a raw TCP tunnel.
// Explicit proxyUrl is authoritative. Imported Xray JSON is inspected for a
// supported loopback SOCKS/HTTP inbound, including authentication.
func ProfileProxyURL(p model.Profile) (string, error) {
	if p.ProxyURL != "" {
		if _, err := proxyURL(p.ProxyURL); err != nil {
			return "", err
		}
		return p.ProxyURL, nil
	}
	if p.Role == "server" {
		return "", errors.New("a server profile has no implicit local proxy")
	}
	switch canonical(p.Engine) {
	case "masterdns":
		return "socks5h://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(localPort(p))), nil
	case "gooserelay":
		cfg, err := gooseConfig(p, "client")
		if err != nil {
			return "", err
		}
		port, _ := number(cfg["socks_port"])
		u := &url.URL{Scheme: "socks5h", Host: endpoint("127.0.0.1", port)}
		if user, _ := cfg["socks_user"].(string); user != "" {
			password, _ := cfg["socks_pass"].(string)
			u.User = url.UserPassword(user, password)
		}
		return u.String(), nil
	case "xray", "local":
		if p.Config == "" {
			if _, err := linkOutbound(p.URI); err != nil {
				return "", err
			}
			return "socks5h://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(localPort(p))), nil
		}
		cfg, err := nativeXray(p.Config)
		if err != nil {
			return "", err
		}
		inbounds, _ := cfg["inbounds"].([]any)
		if len(inbounds) == 0 {
			return "socks5h://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(localPort(p))), nil
		}
		for _, value := range inbounds {
			inbound := value.(map[string]any)
			port, _ := number(inbound["port"])
			if p.LocalPort != 0 && port != p.LocalPort {
				continue
			}
			scheme := "http"
			if inbound["protocol"] == "socks" {
				scheme = "socks5h"
			}
			host, _ := inbound["listen"].(string)
			if host == "" || host == "localhost" {
				host = "127.0.0.1"
			}
			u := &url.URL{Scheme: scheme, Host: net.JoinHostPort(host, strconv.Itoa(port))}
			settings, _ := inbound["settings"].(map[string]any)
			accounts, _ := settings["accounts"].([]any)
			if len(accounts) > 0 {
				account, _ := accounts[0].(map[string]any)
				user, _ := account["user"].(string)
				pass, _ := account["pass"].(string)
				if user == "" || pass == "" {
					return "", errors.New("imported proxy has incomplete credentials")
				}
				u.User = url.UserPassword(user, pass)
			} else if settings["auth"] == "password" {
				return "", errors.New("imported proxy requires credentials")
			}
			return u.String(), nil
		}
		return "", errors.New("no supported Xray proxy inbound matches localPort")
	default:
		return "", errors.New("this engine does not imply an HTTP/SOCKS proxy; configure proxyUrl only if the raw tunnel leads to a real proxy")
	}
}

func number(value any) (int, error) {
	switch value := value.(type) {
	case json.Number:
		n, err := strconv.Atoi(string(value))
		return n, err
	case float64:
		if value == float64(int(value)) {
			return int(value), nil
		}
	case int:
		return value, nil
	}
	return 0, fmt.Errorf("integer required")
}
