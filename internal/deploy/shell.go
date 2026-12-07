package deploy

import (
	"fmt"
	"sort"
	"strings"
)

func systemdArg(value string) string {
	// All values passed here are generated paths or vetted CLI words. Escape
	// systemd's specifier/environment syntax as an additional defense; no shell
	// is used for ExecStart.
	value = strings.ReplaceAll(value, "\\", "\\\\")
	value = strings.ReplaceAll(value, `"`, `\"`)
	value = strings.ReplaceAll(value, "%", "%%")
	value = strings.ReplaceAll(value, "$", "$$")
	return `"` + value + `"`
}

func serviceUnit(p preparedProfile, args []string) string {
	var unit strings.Builder
	state := "nikvpn-war-" + p.plan.ID
	fmt.Fprintf(&unit, `[Unit]
Description=nikvpn-war reviewed %s server
Documentation=file:/opt/nikvpn-war/README_EN.md
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=60
StartLimitBurst=3

[Service]
Type=simple
User=%s
Group=%s
WorkingDirectory=/opt/nikvpn-war/profiles/%s
StateDirectory=%s
StateDirectoryMode=0700
RuntimeDirectory=%s
RuntimeDirectoryMode=0700
UMask=0077
ExecStartPre=/bin/bash /opt/nikvpn-war/profiles/%s/check-ports.sh
ExecStart=%s`, p.plan.Engine, p.user, p.user, p.plan.ID, state, state, p.plan.ID, systemdArg("/opt/nikvpn-war/bin/"+p.plan.Binary))
	for _, arg := range args {
		fmt.Fprintf(&unit, " %s", systemdArg(arg))
	}
	unit.WriteString(`
Restart=on-failure
RestartSec=5
TimeoutStopSec=20
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true
RestrictRealtime=true
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
SystemCallArchitectures=native
`)
	lowPort := false
	for _, port := range p.plan.Ports {
		lowPort = lowPort || port.Number < 1024
	}
	if lowPort {
		unit.WriteString("CapabilityBoundingSet=CAP_NET_BIND_SERVICE\nAmbientCapabilities=CAP_NET_BIND_SERVICE\n")
	} else {
		unit.WriteString("CapabilityBoundingSet=\nAmbientCapabilities=\n")
	}
	unit.WriteString("\n[Install]\nWantedBy=multi-user.target\n")
	return unit.String()
}

const portCheckHeader = `#!/bin/bash
set -euo pipefail
PATH=/usr/sbin:/usr/bin:/sbin:/bin
LC_ALL=C
export PATH LC_ALL
command -v ss >/dev/null 2>&1 || { printf '%s\n' 'Missing ss (iproute2); no listener check was possible.' >&2; exit 1; }
check_port() {
    local protocol=$1 port=$2 result
    case "$protocol" in
        tcp) result=$(ss -H -lnt "sport = :$port") || exit 1 ;;
        udp) result=$(ss -H -anu "sport = :$port") || exit 1 ;;
        *) exit 1 ;;
    esac
    if [[ -n "$result" ]]; then
        printf 'Listener conflict on %s port %s; no host service was stopped.\n' "$protocol" "$port" >&2
        exit 1
    fi
}
`

func portCheckScript(ports []Port) string {
	var script strings.Builder
	script.WriteString(portCheckHeader)
	for _, port := range ports {
		fmt.Fprintf(&script, "check_port '%s' '%d'\n", port.Protocol, port.Number)
	}
	return script.String()
}

func installScript(profiles []preparedProfile) string {
	var script strings.Builder
	script.WriteString(installHeader)
	// Stage only a fixed, generated list. A manifest is data, never a source
	// of shell instructions or destination paths.
	for _, name := range []string{"README_EN.md", "README_FA.md", "plan.json", "bin/README.md", "install.sh", "MANIFEST.sha256"} {
		fmt.Fprintf(&script, "stage_file '%s'\n", name)
	}
	binaries := make(map[string]bool)
	for _, p := range profiles {
		for _, file := range p.files {
			fmt.Fprintf(&script, "stage_file '%s'\n", file.name)
		}
		if p.unit != "" {
			fmt.Fprintf(&script, "stage_file 'systemd/%s'\n", p.plan.Service)
			binaries[p.plan.Binary] = true
		}
	}
	script.WriteString("(cd -- \"$STAGE\" && sha256sum --check --strict --status MANIFEST.sha256) || die 'Bundle checksum verification failed.'\n")
	orderedBinaries := make([]string, 0, len(binaries))
	for binary := range binaries {
		orderedBinaries = append(orderedBinaries, binary)
	}
	sort.Strings(orderedBinaries)
	for _, binary := range orderedBinaries {
		fmt.Fprintf(&script, "check_binary '%s'\n", binary)
		fmt.Fprintf(&script, "safe_file \"$BASE/bin/%s\"\n", binary)
	}
	for _, p := range profiles {
		fmt.Fprintf(&script, "safe_dir \"$BASE/profiles/%s\"\n", p.plan.ID)
		for _, file := range p.files {
			fmt.Fprintf(&script, "safe_file \"$BASE/%s\"\n", file.name)
		}
		if p.unit != "" {
			fmt.Fprintf(&script, "safe_file '/etc/systemd/system/%s'\n", p.plan.Service)
			fmt.Fprintf(&script, "if systemctl is-enabled --quiet '%s' 2>/dev/null; then die 'A generated unit is already enabled. Disable it explicitly before replacing its configuration.'; fi\n", p.plan.Service)
			fmt.Fprintf(&script, "check_account '%s'\n", p.user)
			fmt.Fprintf(&script, "/bin/bash \"$STAGE/profiles/%s/check-ports.sh\"\n", p.plan.ID)
		}
	}
	script.WriteString(installMutationHeader)
	for _, binary := range orderedBinaries {
		fmt.Fprintf(&script, "put_file 'bin/%s' \"$BASE/bin/%s\" '0755' 'root' 'bin/%s'\n", binary, binary, binary)
	}
	for _, p := range profiles {
		group, mode, directoryMode := "root", "0600", "0700"
		if p.unit != "" {
			group, mode, directoryMode = p.user, "0640", "0750"
			fmt.Fprintf(&script, "create_account '%s'\n", p.user)
		}
		fmt.Fprintf(&script, "install -d -o root -g '%s' -m '%s' -- \"$BASE/profiles/%s\"\n", group, directoryMode, p.plan.ID)
		for _, file := range p.files {
			fmt.Fprintf(&script, "put_file '%s' \"$BASE/%s\" '%s' '%s' '%s'\n", file.name, file.name, mode, group, file.name)
		}
		if p.unit != "" {
			fmt.Fprintf(&script, "put_file 'systemd/%s' '/etc/systemd/system/%s' '0644' 'root' 'systemd/%s'\n", p.plan.Service, p.plan.Service, p.plan.Service)
		}
	}
	for _, name := range []string{"README_EN.md", "README_FA.md", "plan.json"} {
		fmt.Fprintf(&script, "put_file '%s' \"$BASE/%s\" '0600' 'root' '%s'\n", name, name, name)
	}
	script.WriteString(`systemctl daemon-reload
printf '%s\n' 'Files installed. No service was started or enabled; no firewall or host resolver was changed.'
printf 'Backups (if any): %s\n' "$BACKUP"
printf '%s\n' 'Review private configs and upstream requirements before manually starting a generated unit.'
`)
	return script.String()
}

const installHeader = `#!/bin/bash
# Reviewed offline installer. No engine executable is run during installation.
set -euo pipefail
umask 077
PATH=/usr/sbin:/usr/bin:/sbin:/bin
LC_ALL=C
export PATH LC_ALL
unset CDPATH ENV BASH_ENV
BASE=/opt/nikvpn-war
STAGE=''
BACKUP=''
die() { printf '%s\n' "$*" >&2; exit 1; }
cleanup() {
    local result=$?
    if [[ -n "$STAGE" && "$STAGE" == /var/tmp/nikvpn-war.* && -d "$STAGE" && ! -L "$STAGE" ]]; then
        rm -r -- "$STAGE"
    fi
    if [[ $result -ne 0 && -n "$BACKUP" ]]; then
        printf 'Installation stopped. Existing-file backups are at: %s\n' "$BACKUP" >&2
    fi
}
trap cleanup EXIT
[[ $# -eq 0 ]] || die 'Usage: sudo /bin/bash ./install.sh (no arguments).'
[[ $(id -u) -eq 0 ]] || die 'Root is required to install systemd units and dedicated service accounts.'
for tool in awk bash cat chmod cp dirname find getent grep groupadd id install mktemp od rm sha256sum ss stat systemctl tr uname useradd wc; do
    command -v "$tool" >/dev/null 2>&1 || die "Missing required local tool: $tool. Install it from trusted offline Debian/Ubuntu media."
done
[[ -f /etc/os-release ]] || die 'Expected /etc/os-release on Debian/Ubuntu.'
# Debian/Ubuntu commonly symlink this read-only metadata to /usr/lib/os-release.
# It is parsed as data, never sourced as shell code.
[[ $(stat -Lc '%u' -- /etc/os-release) == 0 ]] || die 'OS metadata must be owned by root.'
os_mode=$(stat -Lc '%a' -- /etc/os-release)
(( (8#$os_mode & 022) == 0 )) || die 'OS metadata has insecure permissions.'
os_id=$(awk -F= '$1 == "ID" {gsub(/"/, "", $2); print $2}' /etc/os-release)
case "$os_id" in debian|ubuntu) ;; *) die 'This installer supports Debian and Ubuntu only.' ;; esac
[[ -d /run/systemd/system ]] || die 'A running systemd system is required.'
systemctl show --property=Version --value >/dev/null || die 'Cannot contact the local systemd manager.'
BUNDLE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
[[ -n "$BUNDLE" && "$BUNDLE" != / ]] || die 'Invalid bundle directory.'
unsafe_entry=$(find "$BUNDLE" ! -type d ! -type f -print -quit) || die 'Cannot inspect bundle paths.'
[[ -z "$unsafe_entry" ]] || die 'Bundle contains a symlink or a non-regular file. Refusing it.'
safe_dir() {
    local target=$1 owner mode
    if [[ -e "$target" || -L "$target" ]]; then
        [[ -d "$target" && ! -L "$target" ]] || die 'An installation directory is a symlink or is not a directory.'
        owner=$(stat -c '%u' -- "$target")
        mode=$(stat -c '%a' -- "$target")
        [[ "$owner" == 0 ]] || die 'Installation directories must be owned by root.'
        (( (8#$mode & 022) == 0 )) || die 'Installation directories must not be writable by group/others.'
    fi
}
safe_file() {
    local target=$1 owner mode
    if [[ -e "$target" || -L "$target" ]]; then
        [[ -f "$target" && ! -L "$target" ]] || die 'An installation file is a symlink or is not a regular file.'
        owner=$(stat -c '%u' -- "$target")
        mode=$(stat -c '%a' -- "$target")
        [[ "$owner" == 0 ]] || die 'Existing installation files must be owned by root.'
        (( (8#$mode & 022) == 0 )) || die 'Existing installation files must not be writable by group/others.'
    fi
}
for target in /opt "$BASE" "$BASE/bin" "$BASE/profiles" "$BASE/backups" /etc /etc/systemd /etc/systemd/system; do
    safe_dir "$target"
done
for target in "$BASE/README_EN.md" "$BASE/README_FA.md" "$BASE/plan.json"; do safe_file "$target"; done
active_units=$(systemctl list-units 'nikvpn-war-*.service' --type=service --state=active,activating,reloading --no-legend --no-pager --plain) || die 'Cannot inspect managed services.'
[[ -z "$active_units" ]] || die 'A nikvpn-war generated service is running. Stop it explicitly before replacing shared binaries/configs.'
STAGE=$(mktemp -d /var/tmp/nikvpn-war.XXXXXXXX)
chmod 0700 -- "$STAGE"
stage_file() {
    local relative=$1
    [[ -f "$BUNDLE/$relative" && ! -L "$BUNDLE/$relative" ]] || die 'A required regular bundle file is missing.'
    install -D -m 0600 -- "$BUNDLE/$relative" "$STAGE/$relative"
}
check_binary() {
    local binary=$1 expected actual header machine expected_machine expected_class
    stage_file "bin/$binary"
    stage_file "bin/$binary.sha256"
    [[ $(wc -c < "$STAGE/bin/$binary.sha256") -le 65 ]] || die 'Binary checksum sidecar must contain only its 64 hexadecimal digits.'
    expected=$(cat -- "$STAGE/bin/$binary.sha256")
    [[ "$expected" =~ ^[0-9a-fA-F]{64}$ ]] || die 'Binary checksum sidecar must contain only its 64 hexadecimal digits.'
    actual=$(sha256sum -- "$STAGE/bin/$binary")
    actual=${actual%% *}
    [[ "$actual" == "${expected,,}" ]] || die 'Local engine binary checksum mismatch.'
    # Verify Linux ELF and machine type without running untrusted code.
    header=$(od -An -tx1 -N20 -- "$STAGE/bin/$binary" | tr -d ' \n')
    [[ ${#header} -eq 40 && ${header:0:8} == 7f454c46 && ${header:10:2} == 01 ]] || die 'Engine must be a little-endian Linux ELF binary, not a script or a Windows executable.'
    case "$(uname -m)" in
        x86_64) expected_machine=3e00; expected_class=02 ;;
        aarch64|arm64) expected_machine=b700; expected_class=02 ;;
        armv7l|armv6l) expected_machine=2800; expected_class=01 ;;
        i386|i486|i586|i686) expected_machine=0300; expected_class=01 ;;
        riscv64) expected_machine=f300; expected_class=02 ;;
        *) die 'Host architecture has no reviewed binary preflight.' ;;
    esac
    machine=${header:36:4}
    [[ "$machine" == "$expected_machine" && ${header:8:2} == "$expected_class" ]] || die 'Engine binary architecture does not match this host.'
}
check_account() {
    local account=$1 entry group_entry account_uid account_gid account_home account_shell group_gid group_members ignored
    if group_entry=$(getent group "$account"); then
        IFS=: read -r ignored ignored group_gid group_members <<< "$group_entry"
        [[ "$group_gid" =~ ^[0-9]+$ && "$group_gid" -gt 0 && "$group_gid" -lt 1000 && -z "$group_members" ]] || die 'Existing service group must be a dedicated system group with no supplementary members.'
        getent passwd | awk -F: -v gid="$group_gid" -v account="$account" '$4 == gid && $1 != account { found=1 } END { exit found ? 1 : 0 }' || die 'Another user has the service group as its primary group.'
    fi
    if entry=$(getent passwd "$account"); then
        IFS=: read -r ignored ignored account_uid account_gid ignored account_home account_shell <<< "$entry"
        [[ "$account_uid" =~ ^[0-9]+$ && "$account_uid" -gt 0 && "$account_uid" -lt 1000 ]] || die 'Existing service account is not a dedicated system user.'
        [[ -n "${group_gid:-}" && "$account_gid" == "$group_gid" ]] || die 'Existing service account has an unexpected primary group.'
        [[ "$(id -G "$account")" == "$group_gid" ]] || die 'Existing service account has supplementary privileges.'
        [[ "$account_home" == /nonexistent && "$account_shell" == /usr/sbin/nologin ]] || die 'Existing service account must have no home or login shell.'
    fi
}
create_account() {
    local account=$1
    getent group "$account" >/dev/null || groupadd --system "$account"
    getent passwd "$account" >/dev/null || useradd --system --gid "$account" --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$account"
    check_account "$account"
}
`

const installMutationHeader = `# All sources, binary hashes, destinations, accounts and listener ports have passed preflight.
install -d -o root -g root -m 0755 -- "$BASE" "$BASE/bin"
install -d -o root -g root -m 0711 -- "$BASE/profiles"
install -d -o root -g root -m 0700 -- "$BASE/backups"
BACKUP=$(mktemp -d "$BASE/backups/install.XXXXXXXX")
chmod 0700 -- "$BACKUP"
put_file() {
    local source=$1 target=$2 mode=$3 group=$4 relative=$5
    safe_file "$target"
    if [[ -f "$target" ]]; then
        install -d -m 0700 -- "$BACKUP/$(dirname -- "$relative")"
        cp -p -- "$target" "$BACKUP/$relative"
    fi
    install -o root -g "$group" -m "$mode" -- "$STAGE/$source" "$target"
}
`
