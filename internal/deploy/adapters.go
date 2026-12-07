package deploy

import (
	"bytes"
	"crypto/ecdh"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/nikvpn-iran/nikvpn-war/internal/model"
)

func validHost(host string) bool {
	if len(host) > 253 || strings.ContainsAny(host, "\r\n\x00") {
		return false
	}
	if net.ParseIP(host) != nil {
		return true
	}
	return validDomain(host)
}

func validDomain(domain string) bool {
	if len(domain) == 0 || len(domain) > 253 {
		return false
	}
	domain = strings.TrimSuffix(domain, ".")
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

func configureService(profile model.Profile, content string, pp *preparedProfile) {
	var ports []Port
	var args []string
	var reason string
	config := "/opt/nikvpn-war/" + pp.plan.ConfigPath
	switch profile.Engine {
	case "xray", "xray-core":
		ports, reason = xrayPorts(content)
		if reason == "" {
			pp.plan.Binary = "xray"
			args = []string{"run", "-config", config}
		}
	case "backhaul":
		ports, reason = backhaulPorts(content)
		if reason == "" {
			pp.plan.Binary = "backhaul"
			args = []string{"-c", config}
		}
	case "dnstt":
		ports, args, reason = dnsttRecipe(profile, content, pp.plan.ID)
		if reason == "" {
			pp.plan.Binary = "dnstt-server"
			pp.files = append(pp.files, bundleFile{name: "profiles/" + pp.plan.ID + "/server.key", data: []byte(profile.Secret), mode: 0600})
			pp.plan.Notes = append(pp.plan.Notes, "The native JSON is an argument document, not a dnstt config. Only its reviewed flags are translated to systemd argv; the private key stays in server.key. DNS delegation and UDP/53 forwarding remain external.")
		}
	case "masterdns", "master-dns", "masterdnsvpn", "master-dns-vpn":
		ports, reason = masterDNSPorts(profile, content)
		if reason == "" {
			pp.plan.Binary = "masterdnsvpn-server"
			args = []string{"-config", config, "-nowait"}
			pp.files = append(pp.files, bundleFile{name: "profiles/" + pp.plan.ID + "/encrypt_key.txt", data: []byte(profile.Secret), mode: 0600})
			pp.plan.Notes = append(pp.plan.Notes, "This recipe targets masterking32/MasterDnsVPN's Go server and its exact generated TOML schema. AES-256-GCM method 5 requires a 32-byte text key. WARN/ERROR logging is required because upstream INFO logs the active encryption key. DNS delegation remains external.")
		}
	case "gooserelay", "goose", "goose-relay", "gooserelayvpn":
		ports, reason = goosePorts(content)
		if reason == "" {
			pp.plan.Binary = "goose-server"
			args = []string{"-config", config}
			pp.plan.Notes = append(pp.plan.Notes, "This recipe targets Kianmhz/GooseRelayVPN's native server JSON. Apps Script provisioning and matching clients remain external; service installation does not establish Google reachability, available quotas or tunnel health.")
		}
	default:
		reason = "This engine has no reviewed offline service recipe. Its generated server config is included for manual deployment only; consult the original engine catalog and upstream documentation."
	}
	if reason != "" {
		pp.plan.Notes = append(pp.plan.Notes, reason)
		return
	}
	pp.plan.Ports = ports
	pp.plan.Service = "nikvpn-war-" + pp.plan.ID + ".service"
	pp.plan.Status = "ready"
	pp.user = "nw-" + strings.TrimPrefix(pp.plan.ID, "p-")[:20]
	pp.unit = serviceUnit(*pp, args)
	pp.files = append(pp.files, bundleFile{name: "profiles/" + pp.plan.ID + "/check-ports.sh", data: []byte(portCheckScript(ports)), mode: 0600})
	pp.plan.Notes = append(pp.plan.Notes,
		"Requires a locally reviewed Linux binary and an independently verified SHA256 sidecar in bin/. No binary is included.",
		"Ports are checked on all local addresses for TCP and UDP; distinct address bindings are deliberately treated as conflicts.",
		"Review authentication and external certificate/asset file dependencies before manually enabling this stopped service.")
}

// xrayPorts only accepts a bounded JSON server configuration whose listeners
// can be enumerated. JSON-with-comments, port ranges, sockets and TUN adapters
// are kept as manual configs rather than bypassing port/security preflight.
func xrayPorts(content string) ([]Port, string) {
	var config struct {
		Inbounds []struct {
			Port     json.RawMessage `json:"port"`
			Listen   string          `json:"listen"`
			Protocol string          `json:"protocol"`
		} `json:"inbounds"`
		API struct {
			Listen string `json:"listen"`
		} `json:"api"`
		Metrics struct {
			Listen string `json:"listen"`
		} `json:"metrics"`
	}
	manual := "Xray requires strict JSON with explicit numeric inbound ports and reviewed TCP/UDP inbound protocols for this service recipe. Socket listeners, ranges, TUN and unresolved bindings require manual deployment."
	if json.Unmarshal([]byte(content), &config) != nil || len(config.Inbounds) == 0 || len(config.Inbounds) > 128 {
		return nil, manual
	}
	var ports []Port
	for _, inbound := range config.Inbounds {
		switch inbound.Protocol {
		case "vless", "vmess", "trojan", "shadowsocks", "socks", "http", "dokodemo-door":
		default:
			return nil, manual
		}
		if inbound.Listen != "" && !validHost(inbound.Listen) {
			return nil, manual
		}
		var n int
		if json.Unmarshal(inbound.Port, &n) != nil {
			var text string
			if json.Unmarshal(inbound.Port, &text) != nil {
				return nil, manual
			}
			var err error
			n, err = strictPort(text)
			if err != nil {
				return nil, manual
			}
		}
		if n < 1 || n > 65535 {
			return nil, manual
		}
		ports = reserveBoth(ports, n)
	}
	for _, addr := range []string{config.API.Listen, config.Metrics.Listen} {
		if addr == "" {
			continue
		}
		n, ok := addressPort(addr)
		if !ok {
			return nil, manual
		}
		ports = reserveBoth(ports, n)
	}
	return uniquePorts(ports), ""
}

// backhaulPorts accepts the deliberately small, unambiguous subset used by
// generated Backhaul configs. It is not a general TOML parser. Any unsupported
// TOML syntax or listener option fails closed to a manual-only deployment.
func backhaulPorts(content string) ([]Port, string) {
	manual := "Backhaul service preflight needs a simple [server] TOML table, explicit bind_addr, explicit web_port = 0, sniffer = false, skip_optz = true, and an enumerable ports array. Other syntax or engine-side host optimizations require manual review."
	values, ok := simpleServerTOML(content)
	if !ok || values["web_port"] != "0" || values["sniffer"] != "false" || values["skip_optz"] != "true" {
		return nil, manual
	}
	bind, ok := tomlString(values["bind_addr"])
	if !ok {
		return nil, manual
	}
	n, ok := addressPort(bind)
	if !ok {
		return nil, manual
	}
	transport, ok := tomlString(values["transport"])
	if !ok {
		return nil, manual
	}
	switch transport {
	case "tcp", "tcpmux", "udp", "ws", "wss", "wsmux", "wssmux":
	default:
		return nil, manual
	}
	ports := reserveBoth(nil, n)
	var mappings []string
	// The supported TOML string-array subset is also valid JSON after
	// removing its single optional trailing comma.
	array := strings.TrimSpace(values["ports"])
	if len(array) < 2 || array[0] != '[' || array[len(array)-1] != ']' {
		return nil, manual
	}
	inside := strings.TrimSpace(array[1 : len(array)-1])
	inside = strings.TrimSuffix(inside, ",")
	if json.Unmarshal([]byte("["+inside+"]"), &mappings) != nil || len(mappings) > 128 {
		return nil, manual
	}
	for _, mapping := range mappings {
		local := strings.SplitN(mapping, "=", 2)[0]
		if strings.Contains(local, "-") {
			return nil, manual
		}
		n, err := strictPort(local)
		if err != nil {
			var found bool
			n, found = addressPort(local)
			if !found {
				return nil, manual
			}
		}
		ports = reserveBoth(ports, n)
	}
	return uniquePorts(ports), ""
}

func simpleServerTOML(content string) (map[string]string, bool) {
	values := make(map[string]string)
	inServer := false
	pendingKey, pending := "", ""
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(stripTOMLComment(line))
		if line == "" {
			continue
		}
		if pendingKey != "" {
			pending += " " + line
			if strings.HasSuffix(line, "]") {
				values[pendingKey] = pending
				pendingKey, pending = "", ""
			}
			continue
		}
		if line == "[server]" && !inServer {
			inServer = true
			continue
		}
		if !inServer || strings.HasPrefix(line, "[") {
			return nil, false
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			return nil, false
		}
		key, value := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
		if _, duplicate := values[key]; duplicate || !plainTOMLKey(key) || value == "" {
			return nil, false
		}
		// Unknown fields could introduce a new listener, a privileged
		// optimization, or another unreviewed behavior in a later release.
		switch key {
		case "bind_addr", "transport", "accept_udp", "token", "keepalive_period", "nodelay", "channel_size", "heartbeat", "mux_con", "mux_version", "mux_framesize", "mux_recievebuffer", "mux_streambuffer", "sniffer", "web_port", "sniffer_log", "tls_cert", "tls_key", "log_level", "skip_optz", "mss", "so_rcvbuf", "so_sndbuf", "ports":
		default:
			return nil, false
		}
		if key == "ports" && strings.HasPrefix(value, "[") && !strings.HasSuffix(value, "]") {
			pendingKey, pending = key, value
			continue
		}
		// All supported non-array values must be a single scalar.
		if key != "ports" {
			if strings.HasPrefix(value, `"`) {
				if _, ok := tomlString(value); !ok {
					return nil, false
				}
			} else if value != "true" && value != "false" {
				if _, err := strconv.ParseUint(value, 10, 32); err != nil {
					return nil, false
				}
			}
		}
		values[key] = value
	}
	return values, inServer && pendingKey == ""
}

func stripTOMLComment(line string) string {
	quoted, escape := false, false
	for i, c := range line {
		if escape {
			escape = false
			continue
		}
		if quoted && c == '\\' {
			escape = true
			continue
		}
		if c == '"' {
			quoted = !quoted
		}
		if c == '#' && !quoted {
			return line[:i]
		}
	}
	return line
}

func plainTOMLKey(key string) bool {
	if key == "" {
		return false
	}
	for _, c := range key {
		if !(c >= 'a' && c <= 'z' || c == '_') {
			return false
		}
	}
	return true
}

func tomlString(value string) (string, bool) {
	if len(value) < 2 || value[0] != '"' || value[len(value)-1] != '"' {
		return "", false
	}
	var out string
	if json.Unmarshal([]byte(value), &out) != nil || strings.ContainsAny(out, "\r\n\x00") {
		return "", false
	}
	return out, true
}

func strictJSON(content string, target any) bool {
	decoder := json.NewDecoder(strings.NewReader(content))
	decoder.DisallowUnknownFields()
	if decoder.Decode(target) != nil {
		return false
	}
	var extra any
	return decoder.Decode(&extra) == io.EOF
}

func goosePorts(content string) ([]Port, string) {
	manual := "GooseRelayVPN needs its exact server JSON schema, an explicit IP listener and a 64-hex-character tunnel key for automatic deployment. Unknown fields or client configs remain manual."
	var cfg struct {
		Host          string `json:"server_host"`
		Port          int    `json:"server_port"`
		Key           string `json:"tunnel_key"`
		UpstreamProxy string `json:"upstream_proxy,omitempty"`
		DebugTiming   bool   `json:"debug_timing,omitempty"`
	}
	if !strictJSON(content, &cfg) || net.ParseIP(cfg.Host) == nil || cfg.Port < 1 || cfg.Port > 65535 {
		return nil, manual
	}
	key, err := hex.DecodeString(cfg.Key)
	if err != nil || len(key) != 32 {
		return nil, manual
	}
	return reserveBoth(nil, cfg.Port), ""
}

func dnsttRecipe(profile model.Profile, content, id string) ([]Port, []string, string) {
	manual := "dnstt-server needs the reviewed structured argument document (-udp, -privkey-file, domain, target), a 64-hex-character private key in Secret, and a loopback TCP upstream. If PublicKey is supplied it must match that private key. Other native text/arguments, missing keys or non-loopback targets remain manual; no command is inferred from text."
	var doc struct {
		Executable string   `json:"executable"`
		Args       []string `json:"args"`
	}
	if !strictJSON(content, &doc) || doc.Executable != "dnstt-server" || len(doc.Args) != 6 || doc.Args[0] != "-udp" || doc.Args[2] != "-privkey-file" || doc.Args[3] != "server.key" || !validDomain(doc.Args[4]) {
		return nil, nil, manual
	}
	port, ok := addressPort(doc.Args[1])
	if !ok {
		return nil, nil, manual
	}
	if _, ok := addressPort(doc.Args[5]); !ok {
		return nil, nil, manual
	}
	target, _, err := net.SplitHostPort(doc.Args[5])
	ip := net.ParseIP(target)
	if err != nil || ip == nil || !ip.IsLoopback() {
		return nil, nil, manual
	}
	key, err := hex.DecodeString(profile.Secret)
	if err != nil || len(key) != 32 {
		return nil, nil, manual
	}
	private, err := ecdh.X25519().NewPrivateKey(key)
	if err != nil {
		return nil, nil, manual
	}
	if profile.PublicKey != "" {
		public, err := hex.DecodeString(profile.PublicKey)
		if err != nil || !bytes.Equal(public, private.PublicKey().Bytes()) {
			return nil, nil, manual
		}
	}
	args := append([]string(nil), doc.Args...)
	args[3] = "/opt/nikvpn-war/profiles/" + id + "/server.key"
	return reserveBoth(nil, port), args, ""
}

func masterDNSPorts(profile model.Profile, content string) ([]Port, string) {
	manual := "MasterDnsVPN needs the exact generated Go-server TOML, AES-256-GCM method 5, a 32-byte printable ASCII shared key in Secret, encrypt_key.txt, an explicit UDP listener and WARN/ERROR logging. Unknown fields, incompatible key lengths or other schema versions remain manual."
	values := make(map[string]string)
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(stripTOMLComment(line))
		if line == "" {
			continue
		}
		pair := strings.SplitN(line, "=", 2)
		if len(pair) != 2 {
			return nil, manual
		}
		key, value := strings.TrimSpace(pair[0]), strings.TrimSpace(pair[1])
		switch key {
		case "DOMAIN", "PROTOCOL_TYPE", "UDP_HOST", "UDP_PORT", "DATA_ENCRYPTION_METHOD", "ENCRYPTION_KEY_FILE", "LOG_LEVEL":
		default:
			return nil, manual
		}
		if _, duplicate := values[key]; duplicate {
			return nil, manual
		}
		values[key] = value
	}
	if len(values) != 7 || values["PROTOCOL_TYPE"] != `"SOCKS5"` || values["DATA_ENCRYPTION_METHOD"] != "5" || values["ENCRYPTION_KEY_FILE"] != `"encrypt_key.txt"` || (values["LOG_LEVEL"] != `"WARN"` && values["LOG_LEVEL"] != `"ERROR"`) {
		return nil, manual
	}
	var domains []string
	if json.Unmarshal([]byte(values["DOMAIN"]), &domains) != nil || len(domains) == 0 || len(domains) > 32 {
		return nil, manual
	}
	for _, domain := range domains {
		if !validDomain(domain) {
			return nil, manual
		}
	}
	host, ok := tomlString(values["UDP_HOST"])
	if !ok || (host != "" && net.ParseIP(host) == nil) {
		return nil, manual
	}
	port, err := strictPort(values["UDP_PORT"])
	if err != nil || len(profile.Secret) != 32 {
		return nil, manual
	}
	for _, c := range []byte(profile.Secret) {
		if c < 0x21 || c > 0x7e {
			return nil, manual
		}
	}
	return reserveBoth(nil, port), ""
}

func strictPort(value string) (int, error) {
	if len(value) < 1 || len(value) > 5 {
		return 0, fmt.Errorf("invalid port")
	}
	for _, c := range value {
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("invalid port")
		}
	}
	n, err := strconv.Atoi(value)
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("invalid port")
	}
	return n, nil
}

func addressPort(address string) (int, bool) {
	host, port, err := net.SplitHostPort(address)
	if err != nil || (host != "" && !validHost(host)) {
		return 0, false
	}
	n, err := strictPort(port)
	return n, err == nil
}

func reserveBoth(ports []Port, number int) []Port {
	return append(ports, Port{Protocol: "tcp", Number: number}, Port{Protocol: "udp", Number: number})
}

func uniquePorts(ports []Port) []Port {
	seen := make(map[Port]bool)
	result := make([]Port, 0, len(ports))
	for _, p := range ports {
		if !seen[p] {
			result = append(result, p)
			seen[p] = true
		}
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Number == result[j].Number {
			return result[i].Protocol < result[j].Protocol
		}
		return result[i].Number < result[j].Number
	})
	return result
}
