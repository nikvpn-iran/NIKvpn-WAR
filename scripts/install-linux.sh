#!/bin/sh
set -eu
# Install a locally supplied, previously verified release. No network fetch.
if [ "$(id -u)" != 0 ]; then echo 'Run as root to install the system service.' >&2; exit 1; fi
case "$(uname -m)" in x86_64) arch=amd64;; aarch64|arm64) arch=arm64;; *) echo 'Supported architectures: amd64 and arm64' >&2; exit 1;; esac
bundle_dir=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
binary="$bundle_dir/nikvpn-war-linux-$arch"
if [ ! -f "$binary" ]; then binary="$bundle_dir/dist/nikvpn-war-linux-$arch"; fi
if [ ! -f "$binary" ]; then echo "Missing release executable: nikvpn-war-linux-$arch" >&2; exit 1; fi
manifest_dir=$(dirname -- "$binary")
if [ ! -f "$manifest_dir/SHA256SUMS" ]; then echo 'Missing SHA256SUMS; verify your release first.' >&2; exit 1; fi
(cd "$manifest_dir" && grep "  nikvpn-war-linux-$arch\$" SHA256SUMS | sha256sum -c -)
if ! id nikvpn-war >/dev/null 2>&1; then useradd --system --home /var/lib/nikvpn-war --shell /usr/sbin/nologin nikvpn-war; fi
install -d -m 0755 /opt/nikvpn-war
install -d -m 0700 -o nikvpn-war -g nikvpn-war /var/lib/nikvpn-war
if [ -f /opt/nikvpn-war/nikvpn-war ]; then cp -p /opt/nikvpn-war/nikvpn-war /opt/nikvpn-war/nikvpn-war.previous; fi
install -m 0755 "$binary" /opt/nikvpn-war/nikvpn-war
if [ ! -f /etc/nikvpn-war.env ]; then
  umask 077
  printf 'NIKVPN_LISTEN=127.0.0.1:8787\nNIKVPN_DATA=/var/lib/nikvpn-war\n' > /etc/nikvpn-war.env
fi
cat > /etc/systemd/system/nikvpn-war.service <<'UNIT'
[Unit]
Description=nikvpn-war personal connectivity panel
After=network-online.target
Wants=network-online.target

[Service]
User=nikvpn-war
Group=nikvpn-war
EnvironmentFile=/etc/nikvpn-war.env
ExecStart=/opt/nikvpn-war/nikvpn-war serve
Restart=on-failure
RestartSec=3
TimeoutStopSec=15
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=strict
ReadWritePaths=/var/lib/nikvpn-war

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now nikvpn-war
echo 'Installed. Default access: http://127.0.0.1:8787 (or SSH port forwarding).'
echo 'Server access: configure NIKVPN_ADMIN_PASSWORD and HTTPS as documented.'
echo 'Raw-packet and privileged network services need separately scoped service permissions.'
