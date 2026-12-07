package engine

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/nikvpn-iran/nikvpn-war/internal/model"
)

// Generate returns one native configuration (or, for dnstt, an explicit argv
// document). Server generation never deploys or executes the server.
func Generate(p model.Profile, role string) (filename, content string, notes []string, err error) {
	notes = []string{}
	if err = Validate(p); err != nil {
		return
	}
	if role == "" {
		role = "client"
	}
	if role != "client" && role != "server" {
		err = errors.New("configuration role must be client or server")
		return
	}
	engineID := canonical(p.Engine)
	if p.Config != "" && engineID != "xray" && engineID != "local" && engineID != "gooserelay" {
		err = errors.New("native imports for this engine are not safely executable here; use structured profile fields for its generator")
		return
	}
	switch engineID {
	case "xray", "local":
		return generateXray(p, role)
	case "masterdns":
		if !validDomain(p.Domain) || p.Secret == "" {
			err = errors.New("MasterDnsVPN needs a delegated tunnel domain and shared encryption key")
			return
		}
		if role == "client" {
			if _, err = masterResolvers(p); err != nil {
				return
			}
			filename = "client_config.toml"
			content = fmt.Sprintf("DOMAINS = [%s]\nDATA_ENCRYPTION_METHOD = 5\nENCRYPTION_KEY = %s\nPROTOCOL_TYPE = \"SOCKS5\"\nLISTEN_IP = \"127.0.0.1\"\nLISTEN_PORT = %d\nSOCKS5_AUTH = false\nLOCAL_DNS_ENABLED = false\nLOCAL_DNS_CACHE_PERSIST_TO_FILE = false\nAUTO_SAVE_RANKED_RESOLVERS = false\nSAVE_MTU_SERVERS_TO_FILE = false\nLOG_LEVEL = \"WARN\"\n", quoted(p.Domain), quoted(p.Secret), localPort(p))
			notes = append(notes, "Current Go MasterDnsVPN schema; AES-256-GCM is method 5 and must match the server.", "Put the profile's explicit resolver IP:port entries in client_resolvers.txt, one per line. Managed starts write this private file and pass -resolvers explicitly.")
		} else {
			port := p.Port
			if port == 0 {
				port = 5300
			}
			filename = "server_config.toml"
			content = fmt.Sprintf("DOMAIN = [%s]\nPROTOCOL_TYPE = \"SOCKS5\"\nUDP_HOST = \"0.0.0.0\"\nUDP_PORT = %d\nDATA_ENCRYPTION_METHOD = 5\nENCRYPTION_KEY_FILE = \"encrypt_key.txt\"\nLOG_LEVEL = \"WARN\"\n", quoted(p.Domain), port)
			notes = append(notes, "Create a separate private encrypt_key.txt containing exactly the profile's shared key. The upstream server loads the key from that file.", "Delegate the tunnel domain's NS records to your server. Arrange UDP/53 reachability externally; this application changes no firewall rules.")
		}
	case "dnstt":
		var args []string
		args, err = dnsttArgs(p, role)
		if err != nil {
			return
		}
		filename = "dnstt-" + role + "-arguments.json"
		content, err = pretty(map[string]any{"executable": "dnstt-" + role, "args": args})
		notes = append(notes, "dnstt has no JSON/YAML configuration schema. This file documents an argument array; it is not passed to dnstt as a configuration file.", "dnstt forwards raw TCP. Its local port is SOCKS/HTTP only when the configured server target is a real SOCKS/HTTP proxy; set proxyUrl explicitly in that case.", "Original documentation: https://www.bamsoftware.com/software/dnstt/ . Delegate NS records and provision server keys externally. UDP DNS mode is detectable; DoH/DoT encrypt only the resolver hop.")
	case "gooserelay":
		var cfg map[string]any
		cfg, err = gooseConfig(p, role)
		if err == nil {
			filename = role + "_config.json"
			content, err = pretty(cfg)
		}
		notes = append(notes, "Original GooseRelayVPN native JSON schema. The same 64-character hex tunnel_key must be installed on the client and VPS exit server.", "Apps Script deployments, accounts and VPS provisioning remain external. Quotas apply per Google account; deployment IDs are not free capacity.")
	case "sni-spoofing-go":
		if role == "server" {
			err = errors.New("SNI-Spoofing-Go is a local TCP forwarder; it has no separate server configuration schema")
			return
		}
		if net.ParseIP(p.Host) == nil || p.Port == 0 || !validDomain(p.Domain) {
			err = errors.New("SNI spoofing needs a literal connect IP, target port and the real application's TLS domain")
			return
		}
		fake := p.PublicKey
		if fake == "" {
			fake = "www.google.com"
		}
		if !validDomain(fake) {
			err = errors.New("the optional PublicKey field must contain the fake SNI domain for this engine")
			return
		}
		filename = "config.json"
		content, err = pretty(map[string]any{"LISTEN_HOST": "127.0.0.1", "LISTEN_PORT": localPort(p), "CONNECT_IP": p.Host, "CONNECT_PORT": p.Port, "FAKE_SNI": fake})
		notes = append(notes, "Keep the real TLS hostname in your application's original link/config: "+p.Domain+". FAKE_SNI is only the injected fake packet; replacing the real TLS hostname breaks authentication.", "This is a raw TCP forwarder, not SOCKS5. Windows requires administrator privileges and separately provisioned WinDivert files.", "Original technique: https://github.com/patterniha/SNI-Spoofing . Linux managed starts are refused because this upstream changes iptables rules.")
	case "backhaul":
		if err = requireEndpoint(p); err != nil {
			return
		}
		if p.Secret == "" {
			err = errors.New("Backhaul requires a shared authentication token")
			return
		}
		filename = "backhaul-" + role + ".toml"
		if role == "client" {
			content = fmt.Sprintf("[client]\nremote_addr = %s\ntransport = \"tcp\"\ntoken = %s\nconnection_pool = 2\ndial_timeout = 10\nretry_interval = 3\nsniffer = false\nweb_port = 0\nlog_level = \"warn\"\nskip_optz = true\n", quoted(endpoint(p.Host, p.Port)), quoted(p.Secret))
		} else {
			if p.LocalPort == 0 {
				err = errors.New("Backhaul server generation requires a forwarded service localPort")
				return
			}
			mapping := fmt.Sprintf("127.0.0.1:%d=127.0.0.1:%d", p.LocalPort, p.LocalPort)
			content = fmt.Sprintf("[server]\nbind_addr = %s\ntransport = \"tcp\"\ntoken = %s\nports = [%s]\nsniffer = false\nweb_port = 0\nlog_level = \"warn\"\nskip_optz = true\n", quoted(endpoint("0.0.0.0", p.Port)), quoted(p.Secret), quoted(mapping))
		}
		notes = append(notes, "Native Backhaul TOML. skip_optz=true prevents upstream host optimization; sniffer and web monitoring are disabled.", "This basic TCP template authenticates with a token but does not encrypt payloads. Forward an encrypted application or configure a reviewed WSS deployment externally.", "Reverse forwarding is not a SOCKS proxy. The sample service mapping binds on server loopback; edit it deliberately before external exposure.")
	case "rathole":
		if err = requireEndpoint(p); err != nil {
			return
		}
		if p.Secret == "" || p.LocalPort == 0 {
			err = errors.New("rathole requires a service token and localPort for the forwarded service")
			return
		}
		filename = "rathole-" + role + ".toml"
		if role == "client" {
			content = fmt.Sprintf("[client]\nremote_addr = %s\n\n[client.services.nikvpn]\ntoken = %s\nlocal_addr = %s\n", quoted(endpoint(p.Host, p.Port)), quoted(p.Secret), quoted(endpoint("127.0.0.1", p.LocalPort)))
		} else {
			content = fmt.Sprintf("[server]\nbind_addr = %s\n\n[server.services.nikvpn]\ntoken = %s\nbind_addr = %s\n", quoted(endpoint("0.0.0.0", p.Port)), quoted(p.Secret), quoted(endpoint("127.0.0.1", p.LocalPort)))
		}
		notes = append(notes, "Native rathole TOML. localPort is an existing service target on the client and the loopback exposure port in the server template; it is not a new local SOCKS listener.", "The basic TCP template authenticates but does not encrypt the transport. Use an encrypted forwarded application or externally configure matching Noise/TLS keys: https://github.com/rapiz1/rathole/blob/main/docs/transport.md .")
	case "frp":
		if err = requireEndpoint(p); err != nil {
			return
		}
		if p.Secret == "" || p.LocalPort == 0 {
			err = errors.New("frp requires a shared token and forwarded service localPort")
			return
		}
		filename = "frp-" + role + ".toml"
		if role == "client" {
			serverName := p.Domain
			if serverName == "" {
				serverName = p.Host
			}
			content = fmt.Sprintf("serverAddr = %s\nserverPort = %d\nauth.method = \"token\"\nauth.token = %s\ntransport.tls.enable = true\ntransport.tls.serverName = %s\ntransport.tls.trustedCaFile = \"ca.crt\"\n\n[[proxies]]\nname = \"nikvpn\"\ntype = \"tcp\"\nlocalIP = \"127.0.0.1\"\nlocalPort = %d\nremotePort = %d\n", quoted(p.Host), p.Port, quoted(p.Secret), quoted(serverName), p.LocalPort, p.LocalPort)
		} else {
			content = fmt.Sprintf("bindPort = %d\nauth.method = \"token\"\nauth.token = %s\ntransport.tls.force = true\ntransport.tls.certFile = \"server.crt\"\ntransport.tls.keyFile = \"server.key\"\n", p.Port, quoted(p.Secret))
		}
		notes = append(notes, "Native current frp TOML; supply the referenced certificate/key or CA files yourself. The server certificate must match the client's TLS serverName.", "Generated only. Configure remote port exposure externally; no frpc/frps process is launched here.")
	case "hysteria2":
		if err = requireEndpoint(p); err != nil {
			return
		}
		if p.Secret == "" {
			err = errors.New("Hysteria 2 requires an authentication password")
			return
		}
		filename = "hysteria2-" + role + ".yaml"
		if role == "client" {
			sni := p.Domain
			if sni == "" {
				sni = p.Host
			}
			content, err = pretty(map[string]any{"server": endpoint(p.Host, p.Port), "auth": p.Secret, "tls": map[string]any{"sni": sni, "insecure": false}, "socks5": map[string]any{"listen": endpoint("127.0.0.1", localPort(p))}})
		} else {
			content, err = pretty(map[string]any{"listen": ":" + strconv.Itoa(p.Port), "tls": map[string]any{"cert": "server.crt", "key": "server.key"}, "auth": map[string]any{"type": "password", "password": p.Secret}})
		}
		notes = append(notes, "JSON is a YAML-compatible representation of the native Hysteria 2 fields. Provide matching TLS certificates externally; certificate verification stays enabled.", "Generated only. Requires usable UDP/QUIC connectivity; no performance or censorship-bypass claim is made.")
	case "shadowsocks-rust":
		if err = requireEndpoint(p); err != nil {
			return
		}
		if p.Secret == "" {
			err = errors.New("Shadowsocks requires a shared password")
			return
		}
		cfg := map[string]any{"server": p.Host, "server_port": p.Port, "password": p.Secret, "method": "chacha20-ietf-poly1305", "mode": "tcp_only"}
		if role == "client" {
			cfg["local_address"], cfg["local_port"] = "127.0.0.1", localPort(p)
		} else {
			cfg["server"] = "0.0.0.0"
		}
		filename = "shadowsocks-" + role + ".json"
		content, err = pretty(cfg)
		notes = append(notes, "Native shadowsocks-rust JSON; method and password must match the peer. Generated only; no plugin is installed or launched.")
	default:
		err = errors.New("this catalog entry requires an external native client; no compatible configuration generator is claimed")
	}
	return
}

func pretty(value any) (string, error) {
	encoded, err := json.MarshalIndent(value, "", "  ")
	return string(encoded) + "\n", err
}

func quoted(value string) string {
	// JSON string escapes are a subset accepted by TOML basic strings for the
	// printable validated inputs used here, and prevent TOML line injection.
	encoded, _ := json.Marshal(value)
	return string(encoded)
}

func masterResolvers(p model.Profile) (string, error) {
	if len(p.Resolvers) == 0 {
		return "", errors.New("MasterDnsVPN requires at least one explicit UDP resolver IP")
	}
	var lines []string
	for _, raw := range p.Resolvers {
		method, address, host, err := resolverEndpoint(raw)
		if err != nil || method != "udp" || net.ParseIP(host) == nil {
			return "", errors.New("MasterDnsVPN's resolver file accepts explicit UDP IP endpoints, not DoH/DoT URLs, hostnames or CIDR ranges")
		}
		lines = append(lines, address)
	}
	return strings.Join(lines, "\n") + "\n", nil
}

func dnsttArgs(p model.Profile, role string) ([]string, error) {
	if !validDomain(p.Domain) {
		return nil, errors.New("dnstt requires a delegated tunnel domain")
	}
	if role == "server" {
		if err := requireEndpoint(p); err != nil {
			return nil, errors.New("dnstt server generation requires host:port for its raw TCP forwarding target")
		}
		return []string{"-udp", ":5300", "-privkey-file", "server.key", p.Domain, endpoint(p.Host, p.Port)}, nil
	}
	if len(p.PublicKey) != 64 || !isHex(p.PublicKey) {
		return nil, errors.New("dnstt requires the server's 64-character hexadecimal public key")
	}
	if len(p.Resolvers) != 1 {
		return nil, errors.New("dnstt requires exactly one resolver; no resolver load balancing is assumed")
	}
	method, address, _, err := resolverEndpoint(p.Resolvers[0])
	if err != nil {
		return nil, err
	}
	return []string{"-" + method, address, "-pubkey", p.PublicKey, p.Domain, endpoint("127.0.0.1", localPort(p))}, nil
}

func generateXray(p model.Profile, role string) (string, string, []string, error) {
	notes := []string{"Original Xray-core native JSON. Running a process is not proof of working egress; use a verified HTTPS proxy probe."}
	var cfg map[string]any
	var err error
	if p.Config != "" {
		if role != "client" {
			return "", "", notes, errors.New("a native client import cannot safely be converted to a server configuration")
		}
		cfg, err = nativeXray(p.Config)
		if err != nil {
			return "", "", notes, err
		}
		notes = append(notes, "Imported outbound/routing parameters are preserved. Local listeners are confined to loopback, UDP relay is disabled, and subprocess logs do not write external files.")
	} else {
		outbound, err := linkOutbound(p.URI)
		if err != nil {
			return "", "", notes, err
		}
		cfg = map[string]any{"outbounds": []any{outbound}}
		if role == "server" {
			return xrayServer(p, outbound, notes)
		}
	}
	cfg["log"] = map[string]any{"loglevel": "warning", "access": "none"}
	inbounds, _ := cfg["inbounds"].([]any)
	if len(inbounds) == 0 {
		inbounds = []any{map[string]any{"tag": "local-socks", "listen": "127.0.0.1", "port": localPort(p), "protocol": "socks", "settings": map[string]any{"auth": "noauth", "udp": false}}}
	} else {
		matched := p.LocalPort == 0
		for _, value := range inbounds {
			inbound := value.(map[string]any)
			port, _ := number(inbound["port"])
			matched = matched || port == p.LocalPort
			if inbound["listen"] == nil || inbound["listen"] == "" || inbound["listen"] == "localhost" {
				inbound["listen"] = "127.0.0.1"
			}
			settings, _ := inbound["settings"].(map[string]any)
			if settings == nil {
				settings = map[string]any{}
			}
			if inbound["protocol"] == "socks" {
				settings["udp"] = false
			}
			inbound["settings"] = settings
		}
		if !matched {
			return "", "", notes, errors.New("profile localPort does not match any imported Xray inbound; edit the native configuration explicitly")
		}
	}
	cfg["inbounds"] = inbounds
	content, err := pretty(cfg)
	return "xray-client.json", content, notes, err
}

func xrayServer(p model.Profile, outbound map[string]any, notes []string) (string, string, []string, error) {
	spec, err := parseLink(p.URI)
	if err != nil {
		return "", "", notes, err
	}
	protocol := outbound["protocol"].(string)
	stream := outbound["streamSettings"].(map[string]any)
	if stream["security"] == "reality" {
		return "", "", notes, errors.New("a REALITY client public key cannot generate a server private key; supply a native server configuration externally")
	}
	settings := map[string]any{}
	switch protocol {
	case "vless":
		client := map[string]any{"id": spec.ID}
		if flow := spec.Query.Get("flow"); flow != "" {
			client["flow"] = flow
		}
		settings["clients"], settings["decryption"] = []any{client}, "none"
	case "vmess":
		settings["clients"] = []any{map[string]any{"id": spec.ID, "alterId": 0}}
	case "trojan":
		settings["clients"] = []any{map[string]any{"password": spec.Password}}
	case "shadowsocks":
		settings["method"], settings["password"], settings["network"] = spec.Method, spec.Password, "tcp"
		if strings.HasPrefix(spec.Method, "2022-") {
			return "", "", notes, errors.New("Shadowsocks 2022 server key/user topology cannot be inferred from a client link")
		}
	}
	if stream["security"] == "tls" {
		stream["tlsSettings"] = map[string]any{"certificates": []any{map[string]any{"certificateFile": "server.crt", "keyFile": "server.key"}}}
		notes = append(notes, "Supply private server.key and server.crt files whose certificate matches the original link's real TLS serverName. These files are never generated or deployed automatically.")
	}
	cfg := map[string]any{"log": map[string]any{"loglevel": "warning"}, "inbounds": []any{map[string]any{"listen": "0.0.0.0", "port": spec.Port, "protocol": protocol, "settings": settings, "streamSettings": stream}}, "outbounds": []any{map[string]any{"protocol": "freedom", "settings": map[string]any{}}}}
	content, err := pretty(cfg)
	return "xray-server.json", content, notes, err
}

func gooseConfig(p model.Profile, role string) (map[string]any, error) {
	cfg := map[string]any{}
	if p.Config != "" {
		decoder := json.NewDecoder(strings.NewReader(p.Config))
		decoder.UseNumber()
		if err := decoder.Decode(&cfg); err != nil || cfg == nil {
			return nil, errors.New("invalid GooseRelay native JSON")
		}
		var extra any
		if decoder.Decode(&extra) != io.EOF {
			return nil, errors.New("GooseRelay configuration has trailing JSON data")
		}
		allowed := map[string]bool{"socks_host": true, "socks_port": true, "google_host": true, "sni": true, "script_keys": true, "tunnel_key": true, "socks_user": true, "socks_pass": true, "coalesce_step_ms": true, "idle_slots_per_bucket": true, "server_host": true, "server_port": true, "upstream_proxy": true, "debug_timing": true}
		for key := range cfg {
			if !allowed[key] {
				return nil, errors.New("unsupported GooseRelay native configuration field")
			}
		}
	} else {
		cfg["tunnel_key"] = p.Secret
		if role == "client" {
			host := p.Host
			if host == "" {
				host = "216.239.38.120"
			}
			sni := p.Domain
			if sni == "" {
				sni = "www.google.com"
			}
			ids := strings.FieldsFunc(p.PublicKey, func(r rune) bool { return r == ',' || r == ' ' })
			cfg["google_host"], cfg["sni"], cfg["script_keys"] = host, sni, ids
		} else {
			port := p.Port
			if port == 0 {
				port = 8443
			}
			cfg["server_host"], cfg["server_port"] = "0.0.0.0", port
		}
	}
	key, _ := cfg["tunnel_key"].(string)
	if decoded, err := hex.DecodeString(key); err != nil || len(decoded) != 32 {
		return nil, errors.New("GooseRelay tunnel_key must be exactly 64 hexadecimal characters")
	}
	if role == "server" {
		if cfg["script_keys"] != nil || cfg["socks_port"] != nil {
			return nil, errors.New("a GooseRelay client import cannot be converted to a server configuration")
		}
		host, _ := cfg["server_host"].(string)
		port, err := number(cfg["server_port"])
		if !validHost(host) || err != nil || port < 1 || port > 65535 {
			return nil, errors.New("invalid GooseRelay server listener")
		}
		if upstream, exists := cfg["upstream_proxy"]; exists {
			raw, ok := upstream.(string)
			if !ok {
				return nil, errors.New("invalid GooseRelay upstream proxy")
			}
			if raw != "" {
				if _, err := proxyURL(raw); err != nil {
					return nil, err
				}
			}
		}
		return cfg, nil
	}
	if cfg["server_port"] != nil {
		return nil, errors.New("a GooseRelay server import cannot be used as a managed client")
	}
	host, _ := cfg["google_host"].(string)
	if !validHost(host) {
		return nil, errors.New("invalid GooseRelay google_host")
	}
	snis := []string{}
	switch value := cfg["sni"].(type) {
	case string:
		snis = append(snis, value)
	case []any:
		for _, item := range value {
			if value, ok := item.(string); ok {
				snis = append(snis, value)
			} else {
				return nil, errors.New("invalid GooseRelay SNI array")
			}
		}
	}
	if len(snis) == 0 || len(snis) > 8 {
		return nil, errors.New("GooseRelay needs 1 to 8 valid carrier SNI names")
	}
	for _, sni := range snis {
		if !validDomain(sni) {
			return nil, errors.New("invalid GooseRelay carrier SNI")
		}
	}
	var ids []any
	switch value := cfg["script_keys"].(type) {
	case []any:
		ids = value
	case []string:
		for _, id := range value {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 || len(ids) > 16 {
		return nil, errors.New("GooseRelay needs 1 to 16 user-provisioned Apps Script deployments in PublicKey or native script_keys")
	}
	for _, item := range ids {
		id, ok := item.(string)
		if !ok {
			object, ok := item.(map[string]any)
			if !ok || len(object) > 2 {
				return nil, errors.New("invalid GooseRelay deployment entry")
			}
			id, _ = object["id"].(string)
			account, _ := object["account"].(string)
			if len(account) > 100 || hasControl(account) {
				return nil, errors.New("invalid GooseRelay account label")
			}
		}
		if strings.HasPrefix(id, "https://") {
			u, err := url.Parse(id)
			if err != nil || u.Hostname() != "script.google.com" || u.User != nil || u.RawQuery != "" || !strings.HasPrefix(u.Path, "/macros/s/") || !strings.HasSuffix(u.Path, "/exec") {
				return nil, errors.New("invalid Apps Script deployment URL")
			}
			id = strings.TrimSuffix(strings.TrimPrefix(u.Path, "/macros/s/"), "/exec")
		}
		if len(id) == 0 || len(id) > 256 || strings.Trim(id, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") != "" {
			return nil, errors.New("invalid Apps Script deployment ID")
		}
	}
	port := localPort(p)
	if p.LocalPort == 0 && cfg["socks_port"] != nil {
		var err error
		port, err = number(cfg["socks_port"])
		if err != nil || port < 1 || port > 65535 {
			return nil, errors.New("invalid GooseRelay SOCKS port")
		}
	}
	cfg["socks_host"], cfg["socks_port"] = "127.0.0.1", port
	user, _ := cfg["socks_user"].(string)
	password, _ := cfg["socks_pass"].(string)
	if (user == "") != (password == "") || len(user) > 255 || len(password) > 255 || hasControl(user+password) {
		return nil, errors.New("GooseRelay SOCKS username/password must be paired and valid")
	}
	return cfg, nil
}
