package engine

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/nikvpn-iran/nikvpn-war/internal/model"
)

type linkSpec struct {
	Protocol, Host, Name, ID, Password, Method string
	Port                                       int
	Query                                      url.Values
	ExtraVMess                                 map[string]any
}

// Import preserves native JSON/original links. Unsupported link options are
// saved with a warning, then refused by Generate/Start rather than silently
// losing transport, TLS, plugin or authentication parameters.
func Import(text, name string) ([]model.Profile, []string) {
	profiles, failures := []model.Profile{}, []string{}
	text = strings.TrimSpace(strings.TrimPrefix(text, "\ufeff"))
	if text == "" || len(text) > maxConfigSize {
		return profiles, []string{"import must contain between 1 byte and 1 MiB"}
	}
	if len(name) > 200 || hasControl(name) {
		return profiles, []string{"invalid import name"}
	}
	if strings.HasPrefix(text, "{") {
		cfg, err := nativeXray(text)
		if err != nil {
			return profiles, []string{err.Error()}
		}
		p := newProfile("Imported Xray configuration")
		p.Engine, p.Config = "xray", text
		if name != "" {
			p.Name = name
		}
		if inbounds, ok := cfg["inbounds"].([]any); ok && len(inbounds) > 0 {
			p.LocalPort, _ = number(inbounds[0].(map[string]any)["port"])
		}
		return append(profiles, p), failures
	}
	if !strings.Contains(text, "://") {
		decoded, err := decodeBase64(strings.Join(strings.Fields(text), ""))
		if err != nil || len(decoded) > maxConfigSize || !strings.Contains(string(decoded), "://") {
			return profiles, []string{"input is neither native Xray JSON, a supported link, nor a base64 link subscription"}
		}
		text = string(decoded)
	}
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	for index, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if len(profiles) >= 256 {
			failures = append(failures, "subscription exceeds the 256-profile import limit")
			break
		}
		if len(line) > 16384 || hasControl(line) {
			failures = append(failures, fmt.Sprintf("line %d: link is too long or contains control characters", index+1))
			continue
		}
		spec, err := parseLink(line)
		if err != nil {
			failures = append(failures, fmt.Sprintf("line %d: %s", index+1, err))
			continue
		}
		p := newProfile(spec.Name)
		if p.Name == "" {
			p.Name = strings.ToUpper(spec.Protocol) + " · " + spec.Host
		}
		if name != "" {
			p.Name = name
			if len(lines) > 1 {
				p.Name += fmt.Sprintf(" %d", len(profiles)+1)
			}
		}
		p.Engine, p.Host, p.Port, p.URI, p.LocalPort = "xray", spec.Host, spec.Port, line, defaultLocalPort
		p.Secret = spec.Password
		if spec.ID != "" {
			p.Secret = spec.ID
		}
		p.Domain = spec.Query.Get("sni")
		if p.Domain == "" {
			p.Domain = spec.Query.Get("serverName")
		}
		if spec.Protocol == "socks5" || spec.Protocol == "socks5h" || spec.Protocol == "http" || spec.Protocol == "https" {
			p.Engine = "proxy"
			u, _ := url.Parse(line)
			u.Fragment = ""
			p.ProxyURL = u.String()
			p.LocalPort = 0
			if _, err = proxyURL(p.ProxyURL); err != nil {
				failures = append(failures, fmt.Sprintf("line %d: invalid proxy link", index+1))
				continue
			}
		} else if _, err = linkOutbound(line); err != nil {
			failures = append(failures, fmt.Sprintf("line %d: original link saved; %s", index+1, err))
		}
		if err = Validate(p); err != nil {
			failures = append(failures, fmt.Sprintf("line %d: %s", index+1, err))
			continue
		}
		profiles = append(profiles, p)
	}
	return profiles, failures
}

func newProfile(name string) model.Profile {
	id := make([]byte, 16)
	_, _ = rand.Read(id)
	return model.Profile{ID: hex.EncodeToString(id), Name: name, Role: "client", Enabled: true, Resolvers: []string{}, CreatedAt: time.Now().UTC().Format(time.RFC3339Nano)}
}

func decodeBase64(raw string) ([]byte, error) {
	if len(raw) > maxConfigSize*2 {
		return nil, errors.New("base64 input is too large")
	}
	for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if data, err := encoding.DecodeString(raw); err == nil {
			return data, nil
		}
	}
	return nil, errors.New("invalid base64")
}

func parseLink(raw string) (linkSpec, error) {
	spec := linkSpec{Query: url.Values{}}
	if strings.HasPrefix(strings.ToLower(raw), "vmess://") {
		payload := raw[8:]
		if index := strings.IndexByte(payload, '#'); index >= 0 {
			payload = payload[:index]
		}
		decoded, err := decodeBase64(payload)
		if err != nil {
			return spec, errors.New("invalid VMess base64 payload")
		}
		decoder := json.NewDecoder(strings.NewReader(string(decoded)))
		decoder.UseNumber()
		var value map[string]any
		if err = decoder.Decode(&value); err != nil || value == nil {
			return spec, errors.New("invalid VMess JSON payload")
		}
		var trailing any
		if decoder.Decode(&trailing) != io.EOF {
			return spec, errors.New("VMess payload contains trailing data")
		}
		get := func(key string) string {
			switch v := value[key].(type) {
			case string:
				return v
			case json.Number:
				return string(v)
			case bool:
				return strconv.FormatBool(v)
			}
			return ""
		}
		spec.Protocol, spec.Host, spec.ID, spec.Name = "vmess", get("add"), get("id"), get("ps")
		spec.Port, _ = strconv.Atoi(get("port"))
		mapping := map[string]string{"net": "type", "tls": "security", "sni": "sni", "host": "host", "path": "path", "alpn": "alpn", "fp": "fp", "aid": "alterId", "scy": "scy", "allowInsecure": "allowInsecure"}
		for key, destination := range mapping {
			if value := get(key); value != "" {
				spec.Query.Set(destination, value)
			}
		}
		if header := get("type"); header != "" && header != "none" {
			spec.Query.Set("headerType", header)
		}
		spec.ExtraVMess = value
		return validateLinkSpec(spec)
	}
	u, err := url.Parse(raw)
	if err != nil || u == nil || u.Opaque != "" || hasControl(raw) {
		return spec, errors.New("invalid connection link")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "ss" && !strings.Contains(strings.Split(strings.TrimPrefix(raw, "ss://"), "#")[0], "@") {
		encoded := strings.Split(strings.TrimPrefix(raw, "ss://"), "#")[0]
		decoded, err := decodeBase64(encoded)
		if err != nil {
			return spec, errors.New("invalid Shadowsocks base64 payload")
		}
		parts := strings.LastIndexByte(string(decoded), '@')
		if parts < 0 {
			return spec, errors.New("invalid Shadowsocks endpoint")
		}
		credentials := strings.SplitN(string(decoded[:parts]), ":", 2)
		if len(credentials) != 2 {
			return spec, errors.New("invalid Shadowsocks credentials")
		}
		u = &url.URL{Scheme: "ss", Host: string(decoded[parts+1:]), User: url.UserPassword(credentials[0], credentials[1]), Fragment: u.Fragment}
	}
	spec.Protocol, spec.Host, spec.Name = scheme, u.Hostname(), u.Fragment
	spec.Query, err = url.ParseQuery(u.RawQuery)
	if err != nil {
		return spec, errors.New("invalid link parameters")
	}
	for _, values := range spec.Query {
		if len(values) != 1 {
			return spec, errors.New("duplicate link parameters are ambiguous")
		}
	}
	portText := u.Port()
	if portText == "" {
		switch scheme {
		case "trojan", "vless", "https":
			portText = "443"
		case "http":
			portText = "80"
		case "socks5", "socks5h":
			portText = "1080"
		}
	}
	spec.Port, _ = strconv.Atoi(portText)
	switch scheme {
	case "vless":
		if u.User == nil {
			return spec, errors.New("VLESS link is missing the UUID")
		}
		spec.ID = u.User.Username()
		if _, ok := u.User.Password(); ok {
			return spec, errors.New("VLESS UUID userinfo must not contain a password")
		}
	case "trojan":
		if u.User == nil {
			return spec, errors.New("Trojan link is missing the password")
		}
		spec.Password = u.User.Username()
		if _, ok := u.User.Password(); ok {
			return spec, errors.New("Trojan password must be percent-encoded in the userinfo")
		}
	case "ss":
		if u.User == nil {
			return spec, errors.New("Shadowsocks link is missing credentials")
		}
		password, plain := u.User.Password()
		if plain {
			spec.Method, spec.Password = u.User.Username(), password
		} else {
			decoded, err := decodeBase64(u.User.Username())
			if err != nil {
				return spec, errors.New("invalid Shadowsocks credentials")
			}
			parts := strings.SplitN(string(decoded), ":", 2)
			if len(parts) != 2 {
				return spec, errors.New("invalid Shadowsocks method/password")
			}
			spec.Method, spec.Password = parts[0], parts[1]
		}
	case "socks5", "socks5h", "http", "https":
		if u.User != nil {
			spec.ID = u.User.Username()
			spec.Password, _ = u.User.Password()
		}
	default:
		return spec, errors.New("supported links are vless, vmess, trojan, ss, socks5 and http(s)")
	}
	if u.Path != "" && u.Path != "/" {
		return spec, errors.New("connection links must encode transport paths in query parameters")
	}
	return validateLinkSpec(spec)
}

func validateLinkSpec(spec linkSpec) (linkSpec, error) {
	if !validHost(spec.Host) || spec.Port < 1 || spec.Port > 65535 || hasControl(spec.ID+spec.Password+spec.Name) || len(spec.Name) > 200 {
		return spec, errors.New("link has an invalid host, port, name or credentials")
	}
	if spec.Protocol == "vless" || spec.Protocol == "vmess" {
		if !validUUID(spec.ID) {
			return spec, errors.New("VLESS/VMess ID must be a UUID")
		}
	}
	if (spec.Protocol == "trojan" || spec.Protocol == "ss") && spec.Password == "" {
		return spec, errors.New("link password must not be empty")
	}
	for _, values := range spec.Query {
		for _, value := range values {
			if len(value) > 4096 || hasControl(value) {
				return spec, errors.New("link parameter is too long or contains controls")
			}
		}
	}
	return spec, nil
}

func validUUID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	_, err := hex.DecodeString(strings.ReplaceAll(value, "-", ""))
	return err == nil
}

func endpoint(host string, port int) string { return net.JoinHostPort(host, strconv.Itoa(port)) }
