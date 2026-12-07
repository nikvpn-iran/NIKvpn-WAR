package deploy

import (
	"archive/zip"
	"bytes"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/nikvpn-iran/nikvpn-war/internal/engine"
	"github.com/nikvpn-iran/nikvpn-war/internal/model"
)

func testNode() model.Node {
	return model.Node{ID: "node-123", Host: "203.0.113.9", Port: 22, User: "root"}
}

func testProfile() model.Profile {
	return model.Profile{ID: "server-123", Engine: "xray", Name: "private profile", Role: "server", Port: 8443}
}

func xrayConfig(port int) string {
	data, _ := json.Marshal(map[string]any{
		"inbounds":  []any{map[string]any{"listen": "0.0.0.0", "port": port, "protocol": "vless", "settings": map[string]any{"clients": []any{map[string]any{"id": "secret-uuid"}}}}},
		"outbounds": []any{map[string]any{"protocol": "freedom"}},
	})
	return string(data)
}

func fixedGenerator(filename, config string) generateFunc {
	return func(model.Profile, string) (string, string, []string, error) {
		return filename, config, nil, nil
	}
}

func unzip(t *testing.T, data []byte) (map[string][]byte, map[string]*zip.File) {
	t.Helper()
	r, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	files := make(map[string][]byte)
	entries := make(map[string]*zip.File)
	for _, f := range r.File {
		if _, duplicate := files[f.Name]; duplicate {
			t.Fatalf("duplicate ZIP entry %q", f.Name)
		}
		if !safeArchivePath(f.Name) {
			t.Fatalf("unsafe ZIP path %q", f.Name)
		}
		entry, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		content, err := io.ReadAll(entry)
		entry.Close()
		if err != nil {
			t.Fatal(err)
		}
		files[f.Name], entries[f.Name] = content, f
	}
	return files, entries
}

func archivePlan(t *testing.T, files map[string][]byte) BundlePlan {
	t.Helper()
	var plan BundlePlan
	if err := json.Unmarshal(files["plan.json"], &plan); err != nil {
		t.Fatal(err)
	}
	return plan
}

func TestBundlePreservesNativeConfigAndKeepsSecretsOutOfPublicText(t *testing.T) {
	node := testNode()
	node.Name = "$(touch /node-owned)\n[Service]\nUser=root"
	node.Notes = "NODE_PRIVATE_NOTES"
	p := testProfile()
	p.Name = "$(touch /profile-owned)"
	p.Secret = "PRIVATE_KEY_123456789"
	p.BinaryPath = `D:\private\do-not-read.exe`
	p.URI = "private-source-link"
	content := strings.ReplaceAll(xrayConfig(8443), "secret-uuid", p.Secret)
	notes := []string{"Source key: " + p.Secret, "NEVER EXECUTE $(touch /notes-owned)"}
	client := model.Profile{ID: "client", Role: "client", Secret: "CLIENT_KEY_MUST_BE_ABSENT"}
	calls := 0
	generate := func(got model.Profile, role string) (string, string, []string, error) {
		calls++
		if got.ID != p.ID || role != "server" {
			t.Fatal("generator received an unselected/client profile")
		}
		// Even an otherwise safe filename must not expose its source secret.
		return p.Secret + ".json", content, notes, nil
	}
	data, err := build(node, []model.Profile{client, p}, generate)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("generator calls = %d", calls)
	}
	files, entries := unzip(t, data)
	plan := archivePlan(t, files)
	if len(plan.Profiles) != 1 || plan.Skipped != 1 || plan.Profiles[0].Status != "ready" {
		t.Fatalf("unexpected plan: %+v", plan)
	}
	if string(files[plan.Profiles[0].ConfigPath]) != content {
		t.Fatal("native config was modified")
	}
	for name, entry := range entries {
		if strings.Contains(name, p.ID) || strings.Contains(name, node.ID) || strings.Contains(name, p.Secret) {
			t.Fatalf("source data leaked in ZIP path %q", name)
		}
		want := os.FileMode(0600)
		if name == "install.sh" {
			want = 0700
		}
		if entry.Mode().Perm() != want {
			t.Fatalf("unsafe ZIP permissions for %s: %o", name, entry.Mode().Perm())
		}
		if !entry.Mode().IsRegular() {
			t.Fatalf("not a regular ZIP entry: %s", name)
		}
	}
	for _, name := range []string{"README_EN.md", "README_FA.md", "MANIFEST.sha256", "plan.json", "install.sh", "systemd/" + plan.Profiles[0].Service} {
		for _, private := range []string{p.Secret, p.Name, p.URI, p.BinaryPath, node.Name, node.Notes, node.Host, "$(touch /notes-owned)", "CLIENT_KEY_MUST_BE_ABSENT"} {
			if bytes.Contains(files[name], []byte(private)) {
				t.Fatalf("private data leaked into %s", name)
			}
		}
	}
	for _, file := range files {
		if bytes.Contains(file, []byte(client.Secret)) {
			t.Fatal("client secret entered server bundle")
		}
	}
	verifyManifest(t, files)
	second, err := build(node, []model.Profile{client, p}, generate)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, second) {
		t.Fatal("same inputs produced non-reproducible ZIPs")
	}
}

func verifyManifest(t *testing.T, files map[string][]byte) {
	t.Helper()
	seen := make(map[string]bool)
	for _, line := range strings.Split(strings.TrimSpace(string(files["MANIFEST.sha256"])), "\n") {
		parts := strings.SplitN(line, "  ", 2)
		if len(parts) != 2 || len(parts[0]) != 64 {
			t.Fatalf("invalid manifest line %q", line)
		}
		name := parts[1]
		data, exists := files[name]
		if !exists || seen[name] || name == "MANIFEST.sha256" {
			t.Fatalf("invalid manifest entry %q", name)
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != parts[0] {
			t.Fatalf("wrong SHA256 for %s", name)
		}
		seen[name] = true
	}
	if len(seen) != len(files)-1 {
		t.Fatal("manifest does not cover every generated file")
	}
}

func TestMaliciousMetadataAndPathsAreRejectedBeforeGeneration(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*model.Node, *model.Profile)
	}{
		{"node traversal", func(n *model.Node, _ *model.Profile) { n.ID = "../escape" }},
		{"node Windows path", func(n *model.Node, _ *model.Profile) { n.ID = `C:\escape` }},
		{"node shell host", func(n *model.Node, _ *model.Profile) { n.Host = "host; touch /owned" }},
		{"node shell user", func(n *model.Node, _ *model.Profile) { n.User = "root$(id)" }},
		{"node port", func(n *model.Node, _ *model.Profile) { n.Port = 65536 }},
		{"profile traversal", func(_ *model.Node, p *model.Profile) { p.ID = "../escape" }},
		{"profile slash", func(_ *model.Node, p *model.Profile) { p.ID = "a/b" }},
		{"profile backslash", func(_ *model.Node, p *model.Profile) { p.ID = `a\b` }},
		{"profile newline", func(_ *model.Node, p *model.Profile) { p.ID = "a\nExecStart=/bin/evil" }},
		{"profile specifier", func(_ *model.Node, p *model.Profile) { p.ID = "foo%u" }},
		{"profile engine", func(_ *model.Node, p *model.Profile) { p.Engine = "xray;id" }},
		{"profile host", func(_ *model.Node, p *model.Profile) { p.Host = "$(touch /owned)" }},
		{"profile domain", func(_ *model.Node, p *model.Profile) { p.Domain = "a.example\nUser=root" }},
		{"negative port", func(_ *model.Node, p *model.Profile) { p.Port = -1 }},
		{"oversized port", func(_ *model.Node, p *model.Profile) { p.LocalPort = 65536 }},
		{"oversized config", func(_ *model.Node, p *model.Profile) { p.Config = strings.Repeat("x", maxConfigBytes+1) }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			n, p := testNode(), testProfile()
			tc.mutate(&n, &p)
			generate := func(model.Profile, string) (string, string, []string, error) {
				t.Fatal("unsafe input reached generator")
				return "", "", nil, nil
			}
			if _, err := build(n, []model.Profile{p}, generate); err == nil {
				t.Fatal("unsafe metadata accepted")
			}
		})
	}
}

func TestGeneratorCannotChooseArchivePaths(t *testing.T) {
	for _, filename := range []string{"../secret.json", "/etc/cron.d/evil", `C:\evil.json`, `a\evil.json`, "a/b.json", "..", "a\n.json", "a%u.json"} {
		t.Run(filename, func(t *testing.T) {
			if _, err := build(testNode(), []model.Profile{testProfile()}, fixedGenerator(filename, xrayConfig(8443))); err == nil {
				t.Fatal("unsafe generator filename accepted")
			}
		})
	}
}

func TestGenerationFailureIsExplicitAndDoesNotLeakErrorSecrets(t *testing.T) {
	p := testProfile()
	p.Engine = "wireguard"
	data, err := build(testNode(), []model.Profile{p}, func(model.Profile, string) (string, string, []string, error) {
		return "private.key", "", nil, errors.New("SECRET_FROM_ENGINE_ERROR")
	})
	if err != nil {
		t.Fatal(err)
	}
	files, _ := unzip(t, data)
	plan := archivePlan(t, files)
	if plan.Profiles[0].Status != "unsupported" || plan.Profiles[0].Service != "" || plan.Profiles[0].ConfigPath != "" {
		t.Fatalf("unsupported engine has an automatic recipe: %+v", plan.Profiles[0])
	}
	for name, content := range files {
		if strings.HasPrefix(name, "systemd/") || bytes.Contains(content, []byte("SECRET_FROM_ENGINE_ERROR")) {
			t.Fatalf("unsafe unsupported output %s", name)
		}
	}
}

func TestUnknownServerFormatsRemainPrivateManualData(t *testing.T) {
	for _, id := range []string{"masterdns", "dnstt", "gooserelay", "unknown-engine"} {
		t.Run(id, func(t *testing.T) {
			p := testProfile()
			p.Engine = id
			content := "opaque native config\n$(touch /owned)\nsecret=PRIVATE_CONFIG_SECRET"
			data, err := build(testNode(), []model.Profile{p}, fixedGenerator("server.conf", content))
			if err != nil {
				t.Fatal(err)
			}
			files, _ := unzip(t, data)
			plan := archivePlan(t, files)
			if plan.Profiles[0].Status != "manual" || plan.Profiles[0].Service != "" {
				t.Fatal("unknown format received a startup command")
			}
			if string(files[plan.Profiles[0].ConfigPath]) != content {
				t.Fatal("manual native data changed")
			}
			if bytes.Contains(files["install.sh"], []byte("PRIVATE_CONFIG_SECRET")) || bytes.Contains(files["install.sh"], []byte("$(touch /owned)")) {
				t.Fatal("native data interpolated into installer")
			}
		})
	}
}

func TestListenersUseNativePortsAndConflictsFailClosed(t *testing.T) {
	a, b := testProfile(), testProfile()
	b.ID, b.Port = "second-server", 9443
	if _, err := build(testNode(), []model.Profile{a, b}, fixedGenerator("config.json", xrayConfig(8443))); err == nil {
		t.Fatal("native listener overlap was missed")
	}
	b.ID = a.ID
	if _, err := build(testNode(), []model.Profile{a, b}, fixedGenerator("config.json", xrayConfig(8443))); err == nil {
		t.Fatal("duplicate IDs were accepted")
	}
	a.Port = 9000
	data, err := build(testNode(), []model.Profile{a}, fixedGenerator("config.json", xrayConfig(443)))
	if err != nil {
		t.Fatal(err)
	}
	files, _ := unzip(t, data)
	plan := archivePlan(t, files)
	if len(plan.Profiles[0].Ports) != 2 || plan.Profiles[0].Ports[0].Number != 443 {
		t.Fatal("profile port overrode native listener")
	}
	unit := string(files["systemd/"+plan.Profiles[0].Service])
	for _, required := range []string{"User=nw-", "Group=nw-", "NoNewPrivileges=true", "ProtectSystem=strict", "ProtectHome=true", "CapabilityBoundingSet=CAP_NET_BIND_SERVICE", "AmbientCapabilities=CAP_NET_BIND_SERVICE", "ExecStartPre=/bin/bash /opt/nikvpn-war/profiles/"} {
		if !strings.Contains(unit, required) {
			t.Fatalf("missing service hardening %q", required)
		}
	}
	for _, forbidden := range []string{"User=root", "CAP_NET_ADMIN", "secret-uuid", "ExecStart=/bin/sh", "ExecStart=/bin/bash"} {
		if strings.Contains(unit, forbidden) {
			t.Fatalf("unsafe service content %q", forbidden)
		}
	}
	if !bytes.Contains(files["install.sh"], []byte("already enabled")) || !bytes.Contains(files["install.sh"], []byte("check_binary 'xray'")) {
		t.Fatal("missing install preflight")
	}
}

func TestUnenumerableXrayListenersNeverReceiveService(t *testing.T) {
	for _, config := range []string{
		`{"inbounds":[{"port":"1000-2000","protocol":"vless"}]}`,
		`{"inbounds":[{"port":0,"protocol":"vless"}]}`,
		`{"inbounds":[{"port":8443,"listen":"/tmp/socket","protocol":"vless"}]}`,
		`{"inbounds":[{"port":8443,"protocol":"tun"}]}`,
		`{"inbounds":[{"port":8443,"protocol":"vless"}],"metrics":{"listen":"/tmp/socket"}}`,
		`// comment\n{"inbounds":[]}`,
	} {
		data, err := build(testNode(), []model.Profile{testProfile()}, fixedGenerator("config.json", config))
		if err != nil {
			t.Fatal(err)
		}
		files, _ := unzip(t, data)
		if plan := archivePlan(t, files); plan.Profiles[0].Status != "manual" {
			t.Fatalf("unreviewed listener became automatic: %s", config)
		}
	}
}

const safeBackhaul = `[server]
bind_addr = "0.0.0.0:3080"
transport = "tcp"
token = "private#token$(touch /owned)"
web_port = 0
sniffer = false
skip_optz = true
ports = [
    "127.0.0.1:5201=127.0.0.1:5000", # local private mapping
    "6000=6001",
]
`

func TestBackhaulPreflightIncludesEveryNativeListener(t *testing.T) {
	p := testProfile()
	p.Engine = "backhaul"
	data, err := build(testNode(), []model.Profile{p}, fixedGenerator("config.toml", safeBackhaul))
	if err != nil {
		t.Fatal(err)
	}
	files, _ := unzip(t, data)
	plan := archivePlan(t, files)
	profile := plan.Profiles[0]
	if profile.Status != "ready" || profile.Binary != "backhaul" || len(profile.Ports) != 6 {
		t.Fatalf("unexpected Backhaul plan: %+v", profile)
	}
	unit := string(files["systemd/"+profile.Service])
	if !strings.Contains(unit, `"backhaul"`) && !strings.Contains(unit, `/bin/backhaul"`) {
		t.Fatal("missing upstream binary")
	}
	if strings.Contains(unit, "CAP_NET_BIND_SERVICE") || strings.Contains(unit, "private#token") {
		t.Fatal("unneeded privileges or secret in unit")
	}
	if bytes.Contains(files["install.sh"], []byte("$(touch /owned)")) {
		t.Fatal("TOML token became shell code")
	}
	for _, change := range []struct{ from, to string }{
		{"web_port = 0", "web_port = 2060"},
		{"skip_optz = true", "skip_optz = false"},
		{"sniffer = false", "sniffer = true"},
		{"skip_optz = true", ""},
		{"6000=6001", "6000-6100=6001"},
		{"web_port = 0", "web_port = 0\nweb_port = 9999"},
		{"[server]", "[server]\n[client]"},
		{"skip_optz = true", "skip_optz = true\nunreviewed_listener = 9000"},
	} {
		changed := strings.Replace(safeBackhaul, change.from, change.to, 1)
		ports, reason := backhaulPorts(changed)
		if reason == "" || len(ports) != 0 {
			t.Fatalf("unsafe Backhaul options accepted: %s", changed)
		}
	}
}

func TestNoClientOnlyOrEmptyDeployment(t *testing.T) {
	p := testProfile()
	p.Role = "client"
	generate := func(model.Profile, string) (string, string, []string, error) {
		t.Fatal("client-only bundle reached generator")
		return "", "", nil, nil
	}
	if _, err := build(testNode(), []model.Profile{p}, generate); err == nil {
		t.Fatal("client-only deployment accepted")
	}
	if _, err := build(testNode(), nil, generate); err == nil {
		t.Fatal("empty deployment accepted")
	}
}

func TestGeneratedShellParsesWithoutExecutingInstaller(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if runtime.GOOS == "windows" {
		bash = `C:\Program Files\Git\bin\bash.exe`
		_, err = os.Stat(bash)
	}
	if err != nil {
		t.Skip("bash is not available for syntax validation")
	}
	p := testProfile()
	data, err := build(testNode(), []model.Profile{p}, fixedGenerator("config.json", xrayConfig(8443)))
	if err != nil {
		t.Fatal(err)
	}
	files, _ := unzip(t, data)
	for name, content := range files {
		if !strings.HasSuffix(name, ".sh") {
			continue
		}
		local := filepath.Join(t.TempDir(), "syntax.sh")
		if err := os.WriteFile(local, content, 0600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(bash, "-n", filepath.ToSlash(local))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("invalid generated shell in %s: %s: %v", name, out, err)
		}
	}
}

func TestBuildWithRealEngineGenerators(t *testing.T) {
	profiles := []model.Profile{
		{ID: "master-server", Name: "MasterDnsVPN server", Engine: "masterdns", Role: "server", Domain: "t.example.com", Port: 5353, Secret: "0123456789abcdef0123456789abcdef"},
		{ID: "dnstt-server", Name: "dnstt server", Engine: "dnstt", Role: "server", Domain: "t2.example.com", Host: "127.0.0.1", Port: 22, Secret: strings.Repeat("12", 32)},
		{ID: "goose-server", Name: "GooseRelayVPN server", Engine: "gooserelay", Role: "server", Port: 9443, Secret: strings.Repeat("34", 32)},
		{ID: "backhaul-server", Name: "Backhaul server", Engine: "backhaul", Role: "server", Host: "203.0.113.9", Port: 3080, LocalPort: 5201, Secret: "private-backhaul-token"},
		{ID: "xray-server", Name: "Xray server", Engine: "xray", Role: "server", URI: "vless://11111111-1111-4111-8111-111111111111@vpn.example.com:8443?security=none&type=tcp"},
	}
	data, err := Build(testNode(), profiles)
	if err != nil {
		t.Fatal(err)
	}
	files, _ := unzip(t, data)
	plan := archivePlan(t, files)
	if len(plan.Profiles) != len(profiles) {
		t.Fatal("server profiles missing from real bundle")
	}
	for _, source := range profiles {
		_, content, _, err := engine.Generate(source, "server")
		if err != nil {
			t.Fatalf("real engine %s generation failed: %v", source.Engine, err)
		}
		found := false
		for _, p := range plan.Profiles {
			if p.ID != opaqueID("p-", source.ID) {
				continue
			}
			found = true
			if p.Status != "ready" || p.Service == "" || p.Binary == "" {
				t.Fatalf("real %s config did not get a service: %+v", source.Engine, p)
			}
			if string(files[p.ConfigPath]) != content {
				t.Fatalf("real %s native config was modified", source.Engine)
			}
			unit := files["systemd/"+p.Service]
			if source.Secret != "" && bytes.Contains(unit, []byte(source.Secret)) {
				t.Fatalf("%s secret entered public unit", source.Engine)
			}
			if source.Engine == "masterdns" && string(files["profiles/"+p.ID+"/encrypt_key.txt"]) != source.Secret {
				t.Fatal("MasterDnsVPN key file is missing or changed")
			}
			if source.Engine == "dnstt" && string(files["profiles/"+p.ID+"/server.key"]) != source.Secret {
				t.Fatal("dnstt private key file is missing or changed")
			}
		}
		if !found {
			t.Fatalf("real %s profile not in plan", source.Engine)
		}
	}
	preview, err := Plan(testNode(), profiles)
	if err != nil {
		t.Fatal(err)
	}
	previewJSON, _ := json.Marshal(preview)
	actualJSON, _ := json.Marshal(plan)
	if !bytes.Equal(previewJSON, actualJSON) {
		t.Fatal("Plan and Build disagree")
	}
	verifyManifest(t, files)
}

func TestDNSTTRejectsInjectedArgumentsAndMismatchedKeys(t *testing.T) {
	p := model.Profile{ID: "dnstt-server", Name: "dnstt", Engine: "dnstt", Role: "server", Host: "127.0.0.1", Port: 22, Domain: "t.example.com", Secret: strings.Repeat("12", 32)}
	_, doc, _, err := engine.Generate(p, "server")
	if err != nil {
		t.Fatal(err)
	}
	privateBytes, _ := hex.DecodeString(p.Secret)
	private, _ := ecdh.X25519().NewPrivateKey(privateBytes)
	p.PublicKey = hex.EncodeToString(private.PublicKey().Bytes())
	if _, _, reason := dnsttRecipe(p, doc, opaqueID("p-", p.ID)); reason != "" {
		t.Fatal("matching dnstt key pair was refused")
	}
	for _, change := range []struct{ from, to string }{
		{"dnstt-server", "/bin/sh"},
		{"-privkey-file", "-privkey"},
		{"server.key", "../../escape.key"},
		{"t.example.com", "$(touch /owned)"},
		{"127.0.0.1:22", "203.0.113.7:22"},
		{"127.0.0.1:22", "localhost:22"},
	} {
		changed := strings.Replace(doc, change.from, change.to, 1)
		if _, args, reason := dnsttRecipe(p, changed, opaqueID("p-", p.ID)); reason == "" || args != nil {
			t.Fatalf("unsafe dnstt arguments accepted: %s", changed)
		}
	}
	p.PublicKey = strings.Repeat("00", 32)
	if _, _, reason := dnsttRecipe(p, doc, opaqueID("p-", p.ID)); reason == "" {
		t.Fatal("mismatched dnstt keys accepted")
	}
	p.PublicKey, p.Secret = "", ""
	if _, _, reason := dnsttRecipe(p, doc, opaqueID("p-", p.ID)); reason == "" {
		t.Fatal("missing dnstt key accepted")
	}
}

func TestMasterDNSRejectsKeyReplacementAndKeyLogging(t *testing.T) {
	p := model.Profile{ID: "master-server", Name: "MasterDnsVPN", Engine: "masterdns", Role: "server", Domain: "t.example.com", Secret: strings.Repeat("a", 32)}
	_, config, _, err := engine.Generate(p, "server")
	if err != nil {
		t.Fatal(err)
	}
	if _, reason := masterDNSPorts(p, config); reason != "" {
		t.Fatal("valid generated MasterDnsVPN config was refused")
	}
	for _, change := range []struct{ from, to string }{
		{`LOG_LEVEL = "WARN"`, `LOG_LEVEL = "INFO"`},
		{`ENCRYPTION_KEY_FILE = "encrypt_key.txt"`, `ENCRYPTION_KEY_FILE = "../../escape"`},
		{"DATA_ENCRYPTION_METHOD = 5", "DATA_ENCRYPTION_METHOD = 0"},
		{"UDP_PORT = 5300", "UDP_PORT = 5300\nUDP_PORT = 9999"},
	} {
		changed := strings.Replace(config, change.from, change.to, 1)
		if _, reason := masterDNSPorts(p, changed); reason == "" {
			t.Fatalf("unsafe MasterDnsVPN config accepted: %s", changed)
		}
	}
	for _, key := range []string{"", strings.Repeat("a", 64), strings.Repeat("a", 31) + "\n", strings.Repeat("a", 31) + " "} {
		p.Secret = key
		if _, reason := masterDNSPorts(p, config); reason == "" {
			t.Fatal("incompatible or trimmed MasterDnsVPN key accepted")
		}
	}
}
