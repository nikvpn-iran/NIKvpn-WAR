package deploy

import (
	"bytes"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func testBash(t *testing.T) string {
	t.Helper()
	bash, err := exec.LookPath("bash")
	if runtime.GOOS == "windows" {
		bash = `C:\Program Files\Git\bin\bash.exe`
		_, err = os.Stat(bash)
	}
	if err != nil {
		t.Skip("bash is not available")
	}
	return bash
}

// Only the unprivileged port-check helper is executed. ss is a shell function
// in this harness, so no real listener, systemd operation or installer runs.
func TestPortChecksFailOnConflictOrInspectionFailure(t *testing.T) {
	bash := testBash(t)
	for _, tc := range []struct {
		name        string
		ss          string
		wantSuccess bool
	}{
		{"free", `ss() { return 0; }`, true},
		{"conflict", `ss() { printf '%s\n' 'LISTEN 0 4096 *:443 *:*'; }`, false},
		{"inspection error", `ss() { return 2; }`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			script := tc.ss + "\n" + portCheckScript([]Port{{Protocol: "tcp", Number: 443}, {Protocol: "udp", Number: 443}})
			cmd := exec.Command(bash, "-s")
			cmd.Stdin = strings.NewReader(script)
			out, err := cmd.CombinedOutput()
			if (err == nil) != tc.wantSuccess {
				t.Fatalf("port guard result disagrees: %s: %v", out, err)
			}
		})
	}
}

// Extract just the binary input check, not the privileged installer. The
// executable sentinel is fake ELF data and is never executed by the helper.
func TestBinaryPreflightUsesIndependentHashAndNeverExecutesInput(t *testing.T) {
	bash := testBash(t)
	start := strings.Index(installHeader, "check_binary() {")
	end := strings.Index(installHeader, "check_account() {")
	if start == -1 || end <= start {
		t.Fatal("binary preflight helper missing")
	}
	helper := installHeader[start:end]
	elf, err := hex.DecodeString("7f454c4602010100000000000000000002003e00")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name        string
		binary      []byte
		checksum    string
		machine     string
		wantSuccess bool
	}{
		{"valid amd64", elf, "valid", "x86_64", true},
		{"wrong architecture", elf, "valid", "aarch64", false},
		{"wrong hash", elf, strings.Repeat("0", 64), "x86_64", false},
		{"script", []byte("#!/bin/bash\nprintf 'ENGINE_EXECUTED'\n"), "valid", "x86_64", false},
		{"unsafe sidecar", elf, strings.Repeat("0", 64) + "  /etc/passwd", "x86_64", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			source := filepath.Join(root, "bin")
			stage := filepath.Join(root, "stage")
			if err := os.MkdirAll(source, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Join(stage, "bin"), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(source, "xray"), tc.binary, 0700); err != nil {
				t.Fatal(err)
			}
			if tc.checksum != "valid" {
				if err := os.WriteFile(filepath.Join(source, "xray.sha256"), []byte(tc.checksum), 0600); err != nil {
					t.Fatal(err)
				}
			}
			preamble := `set -euo pipefail
die() { printf '%s\n' "$*" >&2; exit 1; }
BUNDLE=$(cd -- "$1" && pwd -P)
STAGE=$(cd -- "$2" && pwd -P)
stage_file() { cp -- "$BUNDLE/$1" "$STAGE/$1"; }
`
			if tc.checksum == "valid" {
				preamble += `sum=$(sha256sum -- "$BUNDLE/bin/xray"); printf '%s\n' "${sum%% *}" > "$BUNDLE/bin/xray.sha256"` + "\n"
			}
			preamble += "uname() { printf '%s\\n' '" + tc.machine + "'; }\n"
			cmd := exec.Command(bash, "-s", "--", filepath.ToSlash(root), filepath.ToSlash(stage))
			cmd.Stdin = strings.NewReader(preamble + helper + "\ncheck_binary 'xray'\n")
			out, err := cmd.CombinedOutput()
			if (err == nil) != tc.wantSuccess {
				t.Fatalf("binary preflight result disagrees: %s: %v", out, err)
			}
			if bytes.Contains(out, []byte("ENGINE_EXECUTED")) {
				t.Fatal("input executable was run during preflight")
			}
		})
	}
}
