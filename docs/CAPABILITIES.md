# Capability boundaries

The panel is an offline control surface. It cannot create foreign reachability when every available path is cut. A catalog record preserves an upstream project's identity; support labels distinguish managed processes, generated configuration, external tools and experimental methods.

| Capability | What this release provides | What still depends on the environment |
| --- | --- | --- |
| Local panel | Embedded Persian UI and same-origin API; no CDN, remote login or runtime npm | A running device and access to its loopback listener |
| Profile management | Local create/edit/delete, connection-link import, native config export | Valid private configuration, compatible upstream version |
| Engine management | Hash registration and subprocess management for supported adapters | User-supplied binaries and necessary OS privileges |
| Shared app proxy | Loopback SOCKS5, HTTP CONNECT and ordinary HTTP forwarding through a selected proxy | A real working SOCKS/HTTP upstream; TCP only |
| Connectivity tests | TCP, DNS and HTTPS; an actual verified HTTPS exchange through a proxy is required for tunnel health | Observation is from the machine running the panel, at that moment |
| Emergency selection | Bounded tests of enabled profiles and selection according to auto-failover settings | Engines/paths prepared beforehand; future requests use the new selection |
| DNS tunnels | Compatible configuration and server bundle preparation | Working resolver path, delegated domain, both tunnel endpoints, keys and the upstream protocol's limits |
| Server deployment | Downloadable private configurations, service files and a guarded offline installer | Operator-reviewed binaries, credentials, DNS and installation on a supported server |
| Cloud/shared host | Downloadable provider-specific HTTP relay templates | Account quota, provider policy, compatible HTTP transport and foreign egress |
| Existing 3X-UI | Authenticated inspection of an existing panel and inbound summaries | Existing managed server; 3X-UI retains ownership of its Xray configuration |
| Backup | Password-encrypted export/restore; redacted offline reference kit | Safe password storage; the offline reference kit is not a private backup |

OpenVPN, L2TP/IPsec, Cisco/OpenConnect and other full VPN services need their own clients, server configuration, privileges and packet handling. A TCP carrier cannot automatically carry arbitrary UDP or replace TUN. External catalog entries are integration references, not implemented protocol stacks. MasterDnsVPN UDP support is DNS-specific; do not interpret it as arbitrary UDP. Spoof Tunnel's unencrypted carriers need an appropriate encrypted inner transport. Raw-packet tools must be separately scoped; do not run the whole panel as administrator to make them work.

Cloud relays forward only to the configured origin. Cloudflare/Vercel/Netlify streaming behavior and quotas vary. PHP needs cURL and hosting support for streaming; Apps Script is bounded buffered HTTP forwarding for compatible payloads and cannot provide arbitrary streaming, sockets or VPN service. Shared hosting inside Iran is useful only while it retains the required outgoing path. No provider is assumed reachable during a national shutdown.

The common proxy routes each new connection through the current selection. Existing connections are not migrated. A profile whose only interface is raw TCP cannot be selected as a SOCKS proxy without a real proxy layered inside it. Remote panel access and community tunnel access are separate listeners with separate authentication.

Do not let two managers rewrite one Xray service. If 3X-UI or MoaV owns that service, connect to its exported endpoint or inspection API and keep that ownership. nikvpn-war-managed Xray processes use their own dedicated config and ports.
