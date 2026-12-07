package engine

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
)

func nativeXray(text string) (map[string]any, error) {
	if len(text) == 0 || len(text) > maxConfigSize {
		return nil, errors.New("Xray configuration must be bounded native JSON")
	}
	decoder := json.NewDecoder(strings.NewReader(text))
	decoder.UseNumber()
	var cfg map[string]any
	if err := decoder.Decode(&cfg); err != nil || cfg == nil {
		return nil, errors.New("invalid native Xray JSON object")
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return nil, errors.New("Xray configuration has trailing JSON data")
	}
	allowedRoot := map[string]bool{"log": true, "dns": true, "routing": true, "policy": true, "inbounds": true, "outbounds": true, "stats": true, "transport": true}
	for key := range cfg {
		if !allowedRoot[key] {
			return nil, errors.New("unsupported native Xray top-level field; only client proxy configurations can be managed")
		}
	}
	if err := rejectUnsafeConfig(cfg, 0); err != nil {
		return nil, err
	}
	outbounds, ok := cfg["outbounds"].([]any)
	if !ok || len(outbounds) == 0 || len(outbounds) > 64 {
		return nil, errors.New("native Xray configuration requires 1 to 64 proxy outbounds")
	}
	for index, value := range outbounds {
		outbound, ok := value.(map[string]any)
		if !ok {
			return nil, errors.New("invalid Xray outbound object")
		}
		protocol, _ := outbound["protocol"].(string)
		switch protocol {
		case "vless", "vmess", "trojan", "shadowsocks", "socks", "http":
		case "blackhole":
			if index == 0 {
				return nil, errors.New("the default Xray outbound must be a remote proxy")
			}
		default:
			return nil, errors.New("unsupported Xray outbound; direct, TUN, plugin and command-based egress cannot be imported as a managed tunnel")
		}
		if _, ok := outbound["settings"].(map[string]any); !ok {
			return nil, errors.New("Xray outbound requires native settings")
		}
	}
	if raw, exists := cfg["inbounds"]; exists {
		inbounds, ok := raw.([]any)
		if !ok || len(inbounds) > 16 {
			return nil, errors.New("native Xray inbounds must be an array of at most 16 local proxies")
		}
		seen := map[int]bool{}
		for _, value := range inbounds {
			inbound, ok := value.(map[string]any)
			if !ok {
				return nil, errors.New("invalid Xray inbound object")
			}
			if inbound["protocol"] != "socks" && inbound["protocol"] != "http" {
				return nil, errors.New("only local SOCKS/HTTP Xray inbounds can be managed")
			}
			port, err := number(inbound["port"])
			if err != nil || port < 1 || port > 65535 || seen[port] {
				return nil, errors.New("Xray inbound ports must be unique integers from 1 to 65535")
			}
			seen[port] = true
			if rawListen, exists := inbound["listen"]; exists {
				listen, ok := rawListen.(string)
				if !ok || (listen != "" && listen != "localhost" && (net.ParseIP(listen) == nil || !net.ParseIP(listen).IsLoopback())) {
					return nil, errors.New("managed Xray inbounds must listen on loopback only")
				}
			}
			if stream, exists := inbound["streamSettings"]; exists {
				settings, ok := stream.(map[string]any)
				if !ok || len(settings) > 0 {
					return nil, errors.New("managed local Xray inbounds cannot use extra transport or certificate settings")
				}
			}
			if settings, exists := inbound["settings"]; exists {
				if _, ok := settings.(map[string]any); !ok {
					return nil, errors.New("invalid local Xray inbound settings")
				}
			}
		}
	}
	return cfg, nil
}

func rejectUnsafeConfig(value any, depth int) error {
	if depth > 48 {
		return errors.New("configuration nesting exceeds the safe limit")
	}
	switch value := value.(type) {
	case map[string]any:
		seen := map[string]bool{}
		for key, child := range value {
			folded := strings.ToLower(key)
			if seen[folded] {
				return errors.New("configuration has ambiguous case-insensitive duplicate keys")
			}
			seen[folded] = true
			lower := strings.ToLower(strings.NewReplacer("_", "", "-", "").Replace(key))
			switch lower {
			case "exec", "execute", "executable", "command", "commands", "hook", "hooks", "script", "scripts", "plugin", "plugins", "include", "includes", "environment", "env", "preup", "postup", "predown", "postdown":
				return errors.New("configuration commands, hooks, plugins and external includes are not allowed")
			case "allowinsecure", "insecureskipverify", "skipcertverify":
				if child != false && child != nil {
					return errors.New("TLS certificate verification cannot be disabled")
				}
			case "tproxy", "interface", "interfacename", "mark":
				return errors.New("managed configuration cannot select privileged routing or interfaces")
			}
			if strings.HasSuffix(lower, "file") || strings.HasSuffix(lower, "files") {
				return errors.New("managed imported configuration cannot reference external files")
			}
			if err := rejectUnsafeConfig(child, depth+1); err != nil {
				return err
			}
		}
	case []any:
		if len(value) > 4096 {
			return errors.New("configuration array exceeds the safe limit")
		}
		for _, child := range value {
			if err := rejectUnsafeConfig(child, depth+1); err != nil {
				return err
			}
		}
	case string:
		if len(value) > 65536 || strings.ContainsRune(value, '\x00') {
			return errors.New("configuration value exceeds the safe limit or contains NUL")
		}
	}
	return nil
}

func linkOutbound(raw string) (map[string]any, error) {
	if raw == "" {
		return nil, errors.New("an original connection link or native Xray JSON configuration is required")
	}
	spec, err := parseLink(raw)
	if err != nil {
		return nil, err
	}
	if spec.Protocol == "socks5" || spec.Protocol == "socks5h" || spec.Protocol == "http" || spec.Protocol == "https" {
		return nil, errors.New("existing proxy links use their explicit proxyUrl and do not require a managed Xray process")
	}
	allowed := map[string]bool{"type": true, "network": true, "security": true, "encryption": true, "flow": true, "sni": true, "serverName": true, "fp": true, "alpn": true, "pbk": true, "sid": true, "spx": true, "path": true, "host": true, "serviceName": true, "mode": true, "authority": true, "headerType": true, "allowInsecure": true, "insecure": true, "alterId": true, "aid": true, "scy": true, "ed": true, "eh": true}
	for key := range spec.Query {
		if !allowed[key] {
			return nil, errors.New("unsupported link parameter/plugin; generation is disabled to preserve the original semantics")
		}
	}
	if spec.ExtraVMess != nil {
		known := map[string]bool{"v": true, "ps": true, "add": true, "port": true, "id": true, "aid": true, "scy": true, "net": true, "type": true, "host": true, "path": true, "tls": true, "sni": true, "alpn": true, "fp": true, "allowInsecure": true}
		for key := range spec.ExtraVMess {
			if !known[key] {
				return nil, errors.New("unsupported VMess JSON option; generation is disabled to preserve the original semantics")
			}
		}
	}
	if spec.Protocol != "vless" && (spec.Query.Get("flow") != "" || spec.Query.Get("encryption") != "") {
		return nil, errors.New("VLESS-only options cannot be applied to another protocol")
	}
	if spec.Protocol != "vmess" && (spec.Query.Get("scy") != "" || spec.Query.Get("alterId") != "" || spec.Query.Get("aid") != "") {
		return nil, errors.New("VMess-only cipher/alterId options cannot be discarded")
	}
	if spec.Protocol == "ss" && len(spec.Query) != 0 {
		return nil, errors.New("Shadowsocks plugins and nonstandard transport parameters require an external native configuration")
	}
	for _, key := range []string{"allowInsecure", "insecure"} {
		value := strings.ToLower(spec.Query.Get(key))
		if value != "" && value != "false" && value != "0" {
			return nil, errors.New("TLS certificate verification cannot be disabled")
		}
	}
	outbound := map[string]any{"tag": "proxy"}
	switch spec.Protocol {
	case "vless", "vmess":
		user := map[string]any{"id": spec.ID}
		if spec.Protocol == "vless" {
			if encryption := spec.Query.Get("encryption"); encryption != "" && encryption != "none" {
				return nil, errors.New("unsupported VLESS encryption mode")
			}
			user["encryption"] = "none"
			if flow := spec.Query.Get("flow"); flow != "" {
				if flow != "xtls-rprx-vision" && flow != "xtls-rprx-vision-udp443" {
					return nil, errors.New("unsupported VLESS flow")
				}
				user["flow"] = flow
			}
		} else {
			alterID := spec.Query.Get("alterId")
			if alterID == "" {
				alterID = spec.Query.Get("aid")
			}
			if alterID != "" && alterID != "0" {
				return nil, errors.New("legacy VMess alterId is unsupported; no AEAD conversion was assumed")
			}
			security := spec.Query.Get("scy")
			if security == "" {
				security = "auto"
			}
			switch security {
			case "auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero":
			default:
				return nil, errors.New("unsupported VMess cipher")
			}
			user["security"], user["alterId"] = security, 0
		}
		outbound["protocol"] = spec.Protocol
		outbound["settings"] = map[string]any{"vnext": []any{map[string]any{"address": spec.Host, "port": spec.Port, "users": []any{user}}}}
	case "trojan":
		outbound["protocol"] = "trojan"
		outbound["settings"] = map[string]any{"servers": []any{map[string]any{"address": spec.Host, "port": spec.Port, "password": spec.Password}}}
	case "ss":
		switch spec.Method {
		case "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "chacha20-poly1305", "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305":
		default:
			return nil, errors.New("unsupported Shadowsocks cipher")
		}
		outbound["protocol"] = "shadowsocks"
		outbound["settings"] = map[string]any{"servers": []any{map[string]any{"address": spec.Host, "port": spec.Port, "method": spec.Method, "password": spec.Password}}}
	default:
		return nil, errors.New("unsupported Xray connection link")
	}
	stream, err := streamSettings(spec)
	if err != nil {
		return nil, err
	}
	outbound["streamSettings"] = stream
	return outbound, nil
}

func streamSettings(spec linkSpec) (map[string]any, error) {
	q := spec.Query
	network := q.Get("type")
	if network == "" {
		network = q.Get("network")
	}
	if network == "" || network == "raw" {
		network = "tcp"
	}
	if q.Get("type") != "" && q.Get("network") != "" && q.Get("type") != q.Get("network") {
		return nil, errors.New("conflicting transport parameters")
	}
	if header := q.Get("headerType"); header != "" && header != "none" {
		return nil, errors.New("unsupported TCP/header obfuscation; original link is retained")
	}
	stream := map[string]any{"network": network}
	switch network {
	case "tcp":
		if q.Get("path") != "" || q.Get("host") != "" || q.Get("serviceName") != "" || q.Get("mode") != "" || q.Get("authority") != "" || q.Get("ed") != "" || q.Get("eh") != "" {
			return nil, errors.New("transport options do not match plain TCP; generation is disabled")
		}
	case "ws":
		if q.Get("serviceName") != "" || q.Get("mode") != "" || q.Get("authority") != "" {
			return nil, errors.New("transport options do not match WebSocket")
		}
		path := q.Get("path")
		if path == "" {
			path = "/"
		}
		if !strings.HasPrefix(path, "/") {
			return nil, errors.New("WebSocket path must start with a slash")
		}
		settings := map[string]any{"path": path}
		if host := q.Get("host"); host != "" {
			if !validHostHeader(host) {
				return nil, errors.New("invalid WebSocket Host header")
			}
			settings["headers"] = map[string]any{"Host": host}
		}
		if early := q.Get("ed"); early != "" {
			amount, err := strconv.Atoi(early)
			if err != nil || amount < 0 || amount > 4096 {
				return nil, errors.New("invalid WebSocket early data limit")
			}
			settings["maxEarlyData"] = amount
		}
		if header := q.Get("eh"); header != "" {
			if header != "Sec-WebSocket-Protocol" {
				return nil, errors.New("unsupported WebSocket early data header")
			}
			settings["earlyDataHeaderName"] = header
		}
		stream["wsSettings"] = settings
	case "grpc":
		if q.Get("path") != "" || q.Get("host") != "" || q.Get("ed") != "" || q.Get("eh") != "" {
			return nil, errors.New("transport options do not match gRPC; use serviceName and authority")
		}
		settings := map[string]any{"serviceName": q.Get("serviceName")}
		mode := q.Get("mode")
		if mode != "" && mode != "gun" && mode != "multi" {
			return nil, errors.New("unsupported gRPC mode")
		}
		settings["multiMode"] = mode == "multi"
		if authority := q.Get("authority"); authority != "" {
			if !validHostHeader(authority) {
				return nil, errors.New("invalid gRPC authority")
			}
			settings["authority"] = authority
		}
		stream["grpcSettings"] = settings
	case "httpupgrade":
		if q.Get("serviceName") != "" || q.Get("mode") != "" || q.Get("authority") != "" || q.Get("ed") != "" || q.Get("eh") != "" {
			return nil, errors.New("unsupported HTTPUpgrade transport options")
		}
		path := q.Get("path")
		if path == "" {
			path = "/"
		}
		if !strings.HasPrefix(path, "/") || q.Get("host") != "" && !validHostHeader(q.Get("host")) {
			return nil, errors.New("invalid HTTPUpgrade path or Host")
		}
		stream["httpupgradeSettings"] = map[string]any{"path": path, "host": q.Get("host")}
	default:
		return nil, errors.New("unsupported transport; native TCP, WebSocket, gRPC and HTTPUpgrade are supported without lossy conversion")
	}
	security := q.Get("security")
	if security == "" {
		security = "none"
		if spec.Protocol == "trojan" {
			security = "tls"
		}
	}
	serverName := q.Get("sni")
	if serverName == "" {
		serverName = q.Get("serverName")
	}
	if serverName == "" {
		serverName = spec.Host
	}
	if !validHost(serverName) {
		return nil, errors.New("invalid TLS server name")
	}
	stream["security"] = security
	if q.Get("flow") != "" && (network != "tcp" || security != "tls" && security != "reality") {
		return nil, errors.New("VLESS Vision flow requires TCP with TLS or REALITY")
	}
	switch security {
	case "none":
		if spec.Protocol == "trojan" || q.Get("pbk") != "" || q.Get("sid") != "" || q.Get("spx") != "" || q.Get("sni") != "" || q.Get("serverName") != "" || q.Get("fp") != "" || q.Get("alpn") != "" || q.Get("flow") != "" {
			return nil, errors.New("TLS/REALITY options cannot be discarded on a non-TLS connection")
		}
	case "tls":
		if q.Get("pbk") != "" || q.Get("sid") != "" || q.Get("spx") != "" {
			return nil, errors.New("REALITY key options cannot be applied to ordinary TLS")
		}
		settings := map[string]any{"serverName": serverName, "allowInsecure": false}
		if fingerprint := q.Get("fp"); fingerprint != "" {
			if !validFingerprint(fingerprint) {
				return nil, errors.New("unsupported TLS fingerprint")
			}
			settings["fingerprint"] = fingerprint
		}
		if alpn := q.Get("alpn"); alpn != "" {
			protocols := strings.Split(alpn, ",")
			for _, protocol := range protocols {
				if protocol != "h2" && protocol != "http/1.1" && protocol != "h3" {
					return nil, errors.New("unsupported ALPN value")
				}
			}
			settings["alpn"] = protocols
		}
		stream["tlsSettings"] = settings
	case "reality":
		if spec.Protocol != "vless" || network != "tcp" || q.Get("pbk") == "" || q.Get("alpn") != "" {
			return nil, errors.New("REALITY requires a VLESS TCP link and public key; unsupported options were retained")
		}
		key, err := decodeBase64(q.Get("pbk"))
		if err != nil || len(key) != 32 {
			return nil, errors.New("REALITY public key must encode 32 bytes")
		}
		shortID := q.Get("sid")
		if len(shortID) > 16 || len(shortID)%2 != 0 || !isHex(shortID) {
			return nil, errors.New("invalid REALITY short ID")
		}
		fingerprint := q.Get("fp")
		if fingerprint == "" {
			fingerprint = "chrome"
		}
		if !validFingerprint(fingerprint) {
			return nil, errors.New("unsupported REALITY fingerprint")
		}
		stream["realitySettings"] = map[string]any{"serverName": serverName, "fingerprint": fingerprint, "publicKey": q.Get("pbk"), "shortId": shortID, "spiderX": q.Get("spx")}
	default:
		return nil, errors.New("unsupported transport security; no TLS settings were guessed")
	}
	return stream, nil
}

func validHostHeader(value string) bool {
	if validHost(value) {
		return true
	}
	host, port, err := net.SplitHostPort(value)
	return err == nil && validHost(host) && validPortText(port)
}

func validFingerprint(value string) bool {
	switch value {
	case "chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random", "randomized":
		return true
	}
	return false
}

func isHex(value string) bool {
	for _, char := range value {
		if !(char >= '0' && char <= '9' || char >= 'a' && char <= 'f' || char >= 'A' && char <= 'F') {
			return false
		}
	}
	return true
}
