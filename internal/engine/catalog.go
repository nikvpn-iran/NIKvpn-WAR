// Package engine manages explicitly verified local client executables and
// generates upstream-native configurations. It never installs an engine.
package engine

import (
	"strings"

	"github.com/nikvpn-iran/nikvpn-war/internal/model"
)

// Catalog describes integration levels, not claims that a method works on the
// current network. Managed means subprocess lifecycle support after local
// binary verification; generated means download-only configuration support.
func Catalog() []model.Engine {
	all := []model.Engine{
		entry("proxy", "Existing HTTP / SOCKS5 proxy", "proxy", "external", "https://www.rfc-editor.org/rfc/rfc1928", "Protocol specification", "", []string{"windows", "linux", "darwin"}, []string{"HTTP CONNECT", "SOCKS5 remote DNS", "existing endpoint"}, "An explicit proxyUrl; no process is launched and no direct fallback is supplied"),
		entry("xray", "Xray-core", "proxy", "managed", "https://github.com/XTLS/Xray-core", "MPL-2.0", "xray", []string{"windows", "linux", "darwin"}, []string{"VLESS", "VMess", "Trojan", "Shadowsocks", "SOCKS5", "HTTP CONNECT", "safe native JSON import"}, "A compatible remote server and matching transport/TLS settings; no system routing changes"),
		entry("masterdns", "MasterDnsVPN", "dns", "managed", "https://github.com/masterking32/MasterDnsVPN", "MIT", "masterdnsvpn-client", []string{"windows", "linux", "darwin"}, []string{"DNS tunnel", "SOCKS5", "AES-256-GCM (method 5)", "native TOML"}, "Current Go client, delegated tunnel domain, matching server/key, explicitly configured UDP resolvers"),
		entry("dnstt", "dnstt", "dns", "managed", "https://www.bamsoftware.com/software/dnstt/", "Public domain", "dnstt-client", []string{"windows", "linux", "darwin"}, []string{"DNS tunnel", "DoH", "DoT", "UDP DNS", "raw TCP forwarding"}, "Delegated domain and server public key; local TCP port is only a proxy if the remote target is a proxy"),
		entry("gooserelay", "GooseRelayVPN", "cloud", "managed", "https://github.com/Kianmhz/GooseRelayVPN", "MIT", "goose-client", []string{"windows", "linux", "darwin"}, []string{"SOCKS5", "Google Apps Script relay", "AES-256-GCM", "native JSON"}, "User-deployed Apps Script deployment ID(s), VPS exit server, 64-hex-character tunnel key; third-party quotas apply"),
		entry("sni-spoofing-go", "SNI-Spoofing-Go", "spoofing", "managed", "https://github.com/shahin-saeidpour/SNI-Spoofing-Go", "GPL-3.0", "sni-spoofing", []string{"windows"}, []string{"raw TCP forwarding", "fake ClientHello injection", "native JSON"}, "Windows administrator and separately provisioned WinDivert DLL/driver; credits patterniha/SNI-Spoofing; real application TLS hostname stays unchanged", "Linux config generation only: upstream creates iptables rules, so managed Linux execution is refused"),
		entry("backhaul", "Backhaul", "tunnel", "managed", "https://github.com/Musixal/Backhaul", "AGPL-3.0", "backhaul", []string{"windows", "linux"}, []string{"reverse TCP tunnel", "native TOML", "client lifecycle"}, "Matching remote Backhaul server/token; generated client disables host optimization and monitoring; a TCP reverse tunnel is not a SOCKS proxy"),
		entry("rathole", "rathole", "tunnel", "managed", "https://github.com/rapiz1/rathole", "Apache-2.0", "rathole", []string{"windows", "linux", "darwin"}, []string{"reverse TCP tunnel", "native TOML", "client lifecycle"}, "Matching remote server/service token; forwarding target must already exist; basic TCP template does not encrypt payloads"),
		entry("local", "Local Xray configuration", "proxy", "managed", "https://github.com/XTLS/Xray-core", "MPL-2.0 (Xray-core)", "xray", []string{"windows", "linux", "darwin"}, []string{"restricted imported Xray JSON", "explicit verified local binary"}, "Xray-compatible binary and native client JSON; no arbitrary commands, hooks, external config files, TUN or public listeners"),
		entry("frp", "frp", "tunnel", "generated", "https://github.com/fatedier/frp", "Apache-2.0", "frpc", []string{"windows", "linux", "darwin"}, []string{"reverse TCP tunnel", "native TOML client/server"}, "Separate frpc/frps deployment; generated configuration is not automatically executed"),
		entry("hysteria2", "Hysteria 2", "proxy", "generated", "https://github.com/apernet/hysteria", "MIT", "hysteria", []string{"windows", "linux", "darwin"}, []string{"QUIC", "UDP transport", "SOCKS5", "native YAML-compatible JSON"}, "UDP reachability and a TLS certificate valid for the server name; generated only"),
		entry("shadowsocks-rust", "shadowsocks-rust", "proxy", "generated", "https://github.com/shadowsocks/shadowsocks-rust", "MIT", "sslocal", []string{"windows", "linux", "darwin"}, []string{"Shadowsocks AEAD", "SOCKS5", "native JSON"}, "Matching method/password on ssserver; template uses chacha20-ietf-poly1305"),
		entry("sing-box", "sing-box", "proxy", "external", "https://github.com/SagerNet/sing-box", "GPL-3.0", "sing-box", []string{"windows", "linux", "darwin"}, []string{"multiprotocol", "native configuration required"}, "Use a separately installed official client; schema/version-specific configuration is not converted here"),
		entry("v2ray", "V2Fly V2Ray", "proxy", "external", "https://github.com/v2fly/v2ray-core", "MIT", "v2ray", []string{"windows", "linux", "darwin"}, []string{"VMess", "multiprotocol"}, "External client; Xray launch arguments and JSON are not assumed compatible"),
		entry("trojan-go", "Trojan-Go", "proxy", "external", "https://github.com/p4gefau1t/trojan-go", "GPL-3.0", "trojan-go", []string{"windows", "linux", "darwin"}, []string{"Trojan", "TLS proxy"}, "External native client and valid TLS server identity"),
		entry("wireguard", "WireGuard", "tunnel", "external", "https://www.wireguard.com/", "GPL-2.0 (kernel/tools; components vary)", "wg", []string{"windows", "linux", "darwin"}, []string{"layer 3 VPN", "UDP"}, "OS driver, keys and administrator-managed routes; this application does not alter interfaces or firewall rules"),
		entry("amneziawg", "AmneziaWG", "tunnel", "external", "https://github.com/amnezia-vpn/amneziawg-go", "MIT (Go implementation)", "amneziawg-go", []string{"windows", "linux", "darwin"}, []string{"WireGuard-derived transport", "obfuscation"}, "External driver/client and matching server; privileged networking remains external"),
		entry("openvpn", "OpenVPN", "tunnel", "external", "https://github.com/OpenVPN/openvpn", "GPL-2.0", "openvpn", []string{"windows", "linux", "darwin"}, []string{"layer 3 VPN", "TLS"}, "External client, certificates, privileged virtual adapter and routing setup"),
		entry("tor", "Tor", "proxy", "external", "https://www.torproject.org/", "BSD-3-Clause (components vary)", "tor", []string{"windows", "linux", "darwin"}, []string{"SOCKS5", "onion routing", "bridges"}, "Separately configured Tor/bridges; an explicit existing SOCKS endpoint can be probed"),
		entry("obfs4", "obfs4proxy", "tunnel", "external", "https://gitlab.com/yawning/obfs4", "BSD-3-Clause", "obfs4proxy", []string{"windows", "linux", "darwin"}, []string{"Tor pluggable transport"}, "Tor controller and valid bridge line; not a standalone SOCKS VPN"),
		entry("snowflake", "Snowflake", "tunnel", "external", "https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/snowflake", "BSD-3-Clause", "snowflake-client", []string{"windows", "linux", "darwin"}, []string{"WebRTC", "Tor pluggable transport"}, "Tor integration, broker/rendezvous and volunteer relays; availability is network-dependent"),
		entry("psiphon", "Psiphon", "proxy", "external", "https://github.com/Psiphon-Labs/psiphon-tunnel-core", "GPL-3.0", "psiphon-tunnel-core", []string{"windows", "linux", "darwin"}, []string{"circumvention client"}, "Official/external client and its own server discovery and credentials; no bundled service access"),
		entry("lantern", "Lantern", "proxy", "external", "https://github.com/getlantern/lantern", "GPL-3.0 (components vary)", "lantern", []string{"windows", "linux", "darwin"}, []string{"external proxy client"}, "Official external application and provider availability"),
		entry("udp2raw", "udp2raw", "tunnel", "external", "https://github.com/wangyu-/udp2raw", "MIT", "udp2raw", []string{"linux"}, []string{"UDP encapsulation", "faketcp"}, "Root/raw sockets and externally managed firewall rules; not a complete VPN"),
		entry("kcptun", "kcptun", "tunnel", "external", "https://github.com/xtaci/kcptun", "MIT", "client", []string{"windows", "linux", "darwin"}, []string{"KCP", "TCP forwarding over UDP"}, "Matching external server and another proxy/VPN where needed"),
		entry("chisel", "chisel", "tunnel", "external", "https://github.com/jpillora/chisel", "MIT", "chisel", []string{"windows", "linux", "darwin"}, []string{"SSH over HTTP", "TCP forwarding"}, "External client/server and pinned server fingerprint; no arbitrary command execution from profiles"),
		entry("gost", "GOST", "proxy", "external", "https://github.com/go-gost/gost", "MIT", "gost", []string{"windows", "linux", "darwin"}, []string{"proxy chains", "TCP/UDP forwarding"}, "External v3 native configuration; version-specific schemas are not translated"),
		entry("wstunnel", "wstunnel", "tunnel", "external", "https://github.com/erebe/wstunnel", "BSD-3-Clause", "wstunnel", []string{"windows", "linux", "darwin"}, []string{"WebSocket tunnel", "HTTP/2 tunnel"}, "External server and certificate verification; forwarding alone is not verified internet egress"),
		entry("cloudflared", "Cloudflare Tunnel", "cloud", "external", "https://github.com/cloudflare/cloudflared", "Apache-2.0", "cloudflared", []string{"windows", "linux", "darwin"}, []string{"reverse application tunnel"}, "Cloudflare account/tunnel credentials and external provisioning; not a general client VPN"),
		entry("ssh", "OpenSSH", "tunnel", "external", "https://www.openssh.com/", "BSD-style (components vary)", "ssh", []string{"windows", "linux", "darwin"}, []string{"SOCKS dynamic forwarding", "TCP forwarding"}, "Externally managed host-key trust and authentication; no profile shell commands"),
		entry("iodine", "iodine", "dns", "external", "https://github.com/yarrick/iodine", "ISC", "iodine", []string{"linux", "darwin", "windows"}, []string{"IP over DNS"}, "Delegated domain, external server and privileged TUN interface"),
		entry("dns2tcp", "dns2tcp", "dns", "external", "https://github.com/alex-sector/dns2tcp", "GPL-2.0", "dns2tcpc", []string{"linux", "darwin"}, []string{"TCP over DNS"}, "External native configuration and delegated domain; not an encrypted full VPN"),
		entry("sni-spoofing", "SNI-Spoofing (original)", "spoofing", "experimental", "https://github.com/patterniha/SNI-Spoofing", "GPL-3.0", "", []string{"windows"}, []string{"original fake-SNI technique", "TCP forwarding"}, "Original upstream attribution; Python/WinDivert deployment remains external; no claim of universal censorship bypass"),
		entry("3x-ui", "3X-UI", "panel", "external", "https://github.com/MHSanaei/3x-ui", "GPL-3.0", "", []string{"linux"}, []string{"external Xray server panel", "authenticated read-only inbound inspection"}, "Connect an existing panel through the Nodes page; 3X-UI retains Xray ownership. Provisioning and inbound changes remain external"),
		entry("moav", "MoaV", "toolbox", "external", "https://github.com/MotherofallVPNs", "MIT", "", []string{"linux"}, []string{"external connectivity toolbox"}, "Original upstream reference; review individual components and deployment requirements externally"),
		entry("backpack", "BackPack", "tunnel", "external", "https://github.com/AminMGMT/BackPack", "AGPL-3.0", "", []string{"linux"}, []string{"external tunnel toolkit"}, "Original upstream reference; no installer, host networking change or executable integration is supplied"),
		entry("wattunnel", "WatTunnel", "tunnel", "external", "https://github.com/JohnWatsoon/WatTunnel", "MIT", "", []string{"linux"}, []string{"external tunnel method"}, "Original upstream reference; native deployment and network prerequisites must be reviewed externally"),
		entry("spoof-tunnel", "Spoof Tunnel", "spoofing", "experimental", "https://github.com/ParsaKSH/spoof-tunnel", "Apache-2.0", "", []string{"linux"}, []string{"unencrypted carrier", "external tunnel"}, "Carrier is unencrypted; use an authenticated encrypted application above it; privileged networking and deployment remain external"),
		entry("paqet", "Paqet", "tunnel", "experimental", "https://github.com/hanselime/paqet", "MIT", "", []string{"linux"}, []string{"raw socket transport"}, "Raw sockets and privileged host setup; no managed launch, firewall change or installer is supplied"),
		entry("irantun", "IranTUN", "cloud", "experimental", "https://github.com/0xramin/IranTUN", "Unknown / unverified; review upstream", "", []string{"linux"}, []string{"shared-host relay reference", "requires remaining server egress"}, "Link only. Upstream TLS verification weaknesses prevent executable integration; shared hosting does not create internet egress when the relay has none"),
		entry("bpb-worker-panel", "BPB Worker Panel", "cloud", "external", "https://github.com/bia-pain-bache/BPB-Worker-Panel", "GPL-3.0", "", []string{"cloudflare-workers"}, []string{"external Worker panel"}, "Cloudflare account, external provisioning and provider limits; no credentials, Worker deployment or generated compatibility is claimed"),
		entry("slipnet", "SlipNet", "dns", "external", "https://github.com/anonvector/SlipNet", "AGPL-3.0", "", []string{"android"}, []string{"external DNS tunnel client"}, "Original external application; compatible upstream server and delegated DNS are required; no desktop binary adapter is claimed"),
		entry("openconnect", "OpenConnect", "tunnel", "external", "https://www.infradead.org/openconnect/", "LGPL-2.1", "openconnect", []string{"windows", "linux", "darwin"}, []string{"TLS/DTLS VPN client"}, "External privileged tooling, valid server certificate, authentication and separately managed interface/routes"),
		entry("l2tp-ipsec", "L2TP/IPsec", "tunnel", "external", "https://www.rfc-editor.org/rfc/rfc3193", "Protocol standards; implementation licenses vary", "", []string{"windows", "linux", "darwin"}, []string{"L2TP over IPsec", "external OS VPN tooling"}, "Privileged OS VPN configuration, authenticated IPsec credentials and external routing/firewall management; L2TP alone is not encryption"),
	}
	return all
}

func entry(id, name, category, support, repository, license, binary string, platforms, capabilities []string, requirements ...string) model.Engine {
	return model.Engine{ID: id, Name: name, Category: category, Support: support, Repository: repository,
		License: license, Binary: binary, Platforms: platforms, Capabilities: capabilities,
		Requirements: requirements, Description: strings.Join(requirements, ". ")}
}

func canonical(id string) string {
	switch strings.ToLower(strings.TrimSpace(id)) {
	case "masterdnsvpn", "master-dns", "master-dns-vpn":
		return "masterdns"
	case "gooserelayvpn", "goose-relay", "goose":
		return "gooserelay"
	case "sni", "sni-spoof", "sni-spoofing-go":
		return "sni-spoofing-go"
	case "xray-core":
		return "xray"
	case "local-config", "custom":
		return "local"
	case "hysteria", "hy2":
		return "hysteria2"
	case "shadowsocks":
		return "shadowsocks-rust"
	default:
		return strings.ToLower(strings.TrimSpace(id))
	}
}

func findEngine(id string) (model.Engine, bool) {
	id = canonical(id)
	for _, engine := range Catalog() {
		if engine.ID == id {
			return engine, true
		}
	}
	return model.Engine{}, false
}
