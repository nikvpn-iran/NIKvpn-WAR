# Upstream credits and distribution boundaries

nikvpn-war's original coordination code is MIT licensed. It manages independent upstream programs; each program retains its own name, copyright, license, source obligations and release verification process. A catalog entry or configuration template does not mean the program is bundled or installed. Do not relabel an upstream engine as a nikvpn protocol.

| Project | License / source |
| --- | --- |
| Xray-core | MPL-2.0, https://github.com/XTLS/Xray-core |
| MasterDnsVPN | MIT, https://github.com/masterking32/MasterDnsVPN |
| DNSTT | Public domain, https://www.bamsoftware.com/software/dnstt/ |
| GooseRelayVPN | MIT, https://github.com/Kianmhz/GooseRelayVPN |
| MoaV / moav-client | MIT, https://github.com/MotherofallVPNs |
| 3X-UI | GPL-3.0, https://github.com/MHSanaei/3x-ui |
| BPB Worker Panel | GPL-3.0, https://github.com/bia-pain-bache/BPB-Worker-Panel |
| SlipNet / SlipGate | AGPL-3.0, https://github.com/anonvector |
| Backhaul | AGPL-3.0, https://github.com/Musixal/Backhaul |
| rathole | Apache-2.0, https://github.com/rapiz1/rathole |
| frp | Apache-2.0, https://github.com/fatedier/frp |
| Hysteria 2 | MIT, https://github.com/apernet/hysteria |
| shadowsocks-rust | MIT, https://github.com/shadowsocks/shadowsocks-rust |
| BackPack | AGPL-3.0 plus upstream notices, https://github.com/AminMGMT/BackPack |
| WatTunnel | MIT, https://github.com/JohnWatsoon/WatTunnel |
| SNI-Spoofing-Go / original SNI-Spoofing | GPL-3.0, https://github.com/shahin-saeidpour/SNI-Spoofing-Go / https://github.com/patterniha/SNI-Spoofing |
| Spoof Tunnel | Apache-2.0, https://github.com/ParsaKSH/spoof-tunnel |
| Paqet | MIT, https://github.com/hanselime/paqet |
| IranTUN | No independently verified redistribution license; link-only until resolved, https://github.com/0xramin/IranTUN |
| React / React DOM / scheduler / Vite | MIT, https://github.com/facebook/react / https://github.com/vitejs/vite |
| Lucide | ISC, with Feather portions credited under MIT; https://github.com/lucide-icons/lucide |
| Vazirmatn | SIL Open Font License 1.1, https://github.com/rastikerdar/vazirmatn |

The build includes the exact installed UI dependency and Go runtime license texts in `THIRD-PARTY-LICENSES.txt`, both inside each portable ZIP and at `/THIRD-PARTY-LICENSES.txt` in the embedded app. This is a source/credit index, not a license compatibility opinion. Include the exact upstream notices and corresponding source when distributing engines; hash verification proves matching bytes, not that code is trustworthy. Package-lock.json pins the interface dependencies. Engine binaries remain user-supplied and explicitly registered in this release.
