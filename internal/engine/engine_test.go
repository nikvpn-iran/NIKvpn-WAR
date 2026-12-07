package engine

import (
	"encoding/base64"
	"encoding/json"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/nikvpn-iran/nikvpn-war/internal/model"
)

const fixtureUUID = "1cfa13a5-c8d7-48eb-98da-0f543d617734"

func profileForTests() model.Profile {
	return model.Profile{ID: "test-profile", Name: "test", Engine: "xray", Host: "server.example", Port: 443, URI: "trojan://private-secret@server.example:443?security=tls&sni=real.example", Enabled: true}
}

func TestImportSubscriptionPreservesNativeTransportParameters(t *testing.T) {
	link := "vless://" + fixtureUUID + "@203.0.113.5:443?encryption=none&security=tls&sni=real.example&type=ws&path=%2Fsocket%3Fed%3D2048&host=cdn.example&fp=chrome#original"
	text := base64.RawStdEncoding.EncodeToString([]byte(link + "\nss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:password")) + "@server.example:8388#SS"))
	profiles, errs := Import(text, "")
	if len(errs) != 0 || len(profiles) != 2 || profiles[0].URI != link {
		t.Fatalf("subscription import lost data: profiles=%d errors=%v", len(profiles), errs)
	}
	_, config, _, err := Generate(profiles[0], "client")
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	json.Unmarshal([]byte(config), &cfg)
	outbound := cfg["outbounds"].([]any)[0].(map[string]any)
	stream := outbound["streamSettings"].(map[string]any)
	ws := stream["wsSettings"].(map[string]any)
	if ws["path"] != "/socket?ed=2048" || ws["headers"].(map[string]any)["Host"] != "cdn.example" || stream["tlsSettings"].(map[string]any)["serverName"] != "real.example" {
		t.Fatal("WebSocket/TLS parameters were not faithfully retained")
	}
	if _, _, _, err := Generate(profiles[1], "client"); err != nil {
		t.Fatal(err)
	}
}

func TestUnsupportedTransportIsPreservedButNeverSilentlyConverted(t *testing.T) {
	for _, suffix := range []string{"type=xhttp&path=%2F", "type=kcp&seed=abc", "type=ws&unknownOption=keep", "security=tls&allowInsecure=1"} {
		link := "vless://" + fixtureUUID + "@server.example:443?" + suffix
		profiles, errs := Import(link, "")
		if len(profiles) != 1 || len(errs) == 0 || profiles[0].URI != link {
			t.Fatalf("unsupported link was lost or accepted: profiles=%d errors=%v", len(profiles), errs)
		}
		if _, _, _, err := Generate(profiles[0], "client"); err == nil {
			t.Fatalf("unsupported connection options were discarded: %s", suffix)
		}
	}
}

func TestVMessJSONAndProxyCredentials(t *testing.T) {
	payload := `{"v":"2","ps":"vmess","add":"server.example","port":"443","id":"` + fixtureUUID + `","aid":"0","net":"grpc","type":"none","host":"","path":"","tls":"tls","sni":"real.example"}`
	profiles, errs := Import("vmess://"+base64.StdEncoding.EncodeToString([]byte(payload)), "")
	if len(errs) != 0 || len(profiles) != 1 {
		t.Fatal(errs)
	}
	if _, content, _, err := Generate(profiles[0], "client"); err != nil || !strings.Contains(content, `"protocol": "vmess"`) {
		t.Fatalf("VMess native settings could not be generated: %v", err)
	}
	proxy := "socks5://alice:p%40ss%3Aword@127.0.0.1:1080#local"
	profiles, errs = Import(proxy, "")
	if len(errs) != 0 || len(profiles) != 1 || profiles[0].Engine != "proxy" {
		t.Fatal(errs)
	}
	result, err := ProfileProxyURL(profiles[0])
	u, _ := url.Parse(result)
	password, _ := u.User.Password()
	if err != nil || password != "p@ss:word" || u.Fragment != "" {
		t.Fatal("proxy credentials were not preserved safely")
	}
}

func TestNativeXrayRejectsHooksPublicListenersAndTLSBypass(t *testing.T) {
	base := `{"outbounds":[{"protocol":"trojan","settings":{"servers":[{"address":"server.example","port":443,"password":"secret"}]}}]`
	for _, tail := range []string{
		`,"postUp":"touch exposed"}`,
		`,"routing":{"hook":["cmd","/c","echo exposed"]}}`,
		`,"inbounds":[{"protocol":"socks","listen":"0.0.0.0","port":1080}]}`,
		`,"transport":{"tlsSettings":{"allowInsecure":true}}}`,
		`,"dns":{"hosts":{"domain:private":"ext:external.txt"}},"include":"config.json"}`,
	} {
		profiles, errs := Import(base+tail, "")
		if len(profiles) != 0 || len(errs) == 0 {
			t.Fatalf("unsafe native import accepted: %s", tail)
		}
	}
	profiles, errs := Import(base+`}`, "")
	if len(profiles) != 1 || len(errs) != 0 {
		t.Fatal(errs)
	}
	if _, _, _, err := Generate(profiles[0], "client"); err != nil {
		t.Fatal(err)
	}
}

func TestGeneratorsAreNativeAndRawTunnelsDoNotImplySOCKS(t *testing.T) {
	p := model.Profile{Name: "DNS", Engine: "masterdns", Domain: "t.example", Secret: "shared-key", Resolvers: []string{"127.0.0.1:5353"}, LocalPort: 12000}
	_, config, _, err := Generate(p, "client")
	if err != nil || !strings.Contains(config, "DATA_ENCRYPTION_METHOD = 5") || !strings.Contains(config, `PROTOCOL_TYPE = "SOCKS5"`) {
		t.Fatal("MasterDnsVPN schema/encryption default is incorrect", err)
	}
	p.Resolvers = []string{"127.0.0.0/8"}
	if _, _, _, err := Generate(p, "client"); err == nil {
		t.Fatal("resolver range unexpectedly enabled scanning")
	}
	p.Engine, p.PublicKey, p.Resolvers = "dnstt", strings.Repeat("ab", 32), []string{"https://resolver.example/dns-query"}
	name, config, notes, err := Generate(p, "client")
	if err != nil || !strings.Contains(name, "arguments") || !strings.Contains(config, `"-pubkey"`) || len(notes) == 0 {
		t.Fatal("dnstt generated a fake native config", err)
	}
	if _, err := ProfileProxyURL(p); err == nil {
		t.Fatal("raw dnstt port inferred as SOCKS")
	}
	p.Engine, p.Host, p.Port, p.Domain, p.PublicKey = "sni-spoofing-go", "203.0.113.4", 443, "real.example", "fake.example"
	_, config, notes, err = Generate(p, "client")
	if err != nil || !strings.Contains(config, `"FAKE_SNI": "fake.example"`) || !strings.Contains(strings.Join(notes, " "), "real.example") {
		t.Fatal("SNI generator did not preserve real TLS identity", err)
	}
	for _, id := range []string{"backhaul", "rathole", "frp"} {
		p.Engine = id
		_, config, _, err := Generate(p, "client")
		if err != nil || !strings.Contains(config, "shared-key") {
			t.Fatalf("%s generation failed: %v", id, err)
		}
		if _, err := ProfileProxyURL(p); err == nil {
			t.Fatalf("%s reverse client incorrectly inferred a SOCKS listener", id)
		}
	}
}

func TestGooseNativeJSONPortAndCredentials(t *testing.T) {
	p := model.Profile{Name: "Goose", Engine: "gooserelay", Config: `{"tunnel_key":"` + strings.Repeat("ab", 32) + `","google_host":"216.239.38.120","sni":"www.google.com","script_keys":[{"id":"deployment","account":"first"}],"socks_port":10900,"socks_user":"user","socks_pass":"secret"}`}
	_, config, _, err := Generate(p, "client")
	if err != nil || !strings.Contains(config, `"socks_host": "127.0.0.1"`) {
		t.Fatal(err)
	}
	proxy, err := ProfileProxyURL(p)
	u, _ := url.Parse(proxy)
	if err != nil || u.Port() != "10900" || u.User.Username() != "user" {
		t.Fatal("native Goose proxy port/credentials were lost", err)
	}
}

func buildFixture(t *testing.T) string {
	t.Helper()
	goPath := filepath.Join(runtime.GOROOT(), "bin", "go")
	name := "fixture"
	if runtime.GOOS == "windows" {
		goPath += ".exe"
		name += ".exe"
	}
	path := filepath.Join(t.TempDir(), name)
	command := exec.Command(goPath, "build", "-o", path, "./testdata/fixture.go")
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("could not build executable fixture: %v\n%s", err, output)
	}
	return path
}

func waitRuntime(t *testing.T, m *Manager, id, state string) model.Runtime {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		for _, view := range m.List() {
			if view.ProfileID == id && view.State == state {
				return view
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("runtime never reached %s: %+v", state, m.List())
	return model.Runtime{}
}

func TestManagerVerifiesConfinesTracksExitAndStopsChildren(t *testing.T) {
	binary := buildFixture(t)
	digest, err := hashFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	data := t.TempDir()
	m := NewManager(data)
	defer m.Close()
	for _, candidate := range []string{"xray", binary + " --help", filepath.Dir(binary)} {
		if _, err := m.VerifyBinary("xray", candidate, digest); err == nil {
			t.Fatal("non-file/command accepted as an executable")
		}
	}
	if _, err := m.VerifyBinary("xray", binary, strings.Repeat("0", 64)); err == nil {
		t.Fatal("incorrect executable digest was accepted")
	}
	if _, err := m.VerifyBinary("xray", binary, digest); err != nil {
		t.Fatal(err)
	}
	p := profileForTests()
	p.ID = "../../profile-escape"
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p.LocalPort = listener.Addr().(*net.TCPAddr).Port
	if _, err := m.Start(p); err == nil {
		t.Fatal("occupied port was ignored")
	}
	listener.Close()
	p.URI = "trojan://exit-seven@server.example:443?security=tls"
	view, err := m.Start(p)
	if err != nil || view.State != "running" || strings.Contains(view.Message, "healthy") {
		t.Fatalf("process launch state is wrong: %+v, %v", view, err)
	}
	view = waitRuntime(t, m, p.ID, "failed")
	if !strings.Contains(view.Message, "7") || strings.Contains(view.Message, "exit-seven") {
		t.Fatal("real exit code was not retained safely", view)
	}
	for _, line := range m.Logs(p.ID) {
		if strings.Contains(line, "exit-seven") {
			t.Fatal("child logs exposed credentials")
		}
	}
	p.URI = "trojan://spawn-child@server.example:443?security=tls"
	view, err = m.Start(p)
	if err != nil {
		t.Fatal(err)
	}
	var address string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		matches, _ := filepath.Glob(filepath.Join(data, "runtime", "*", "child-address.txt"))
		if len(matches) > 0 {
			bytes, _ := os.ReadFile(matches[0])
			address = string(bytes)
			if address != "" {
				if runtime.GOOS != "windows" {
					info, _ := os.Stat(filepath.Join(filepath.Dir(matches[0]), "xray-client.json"))
					if info.Mode().Perm() != 0600 {
						t.Fatal("private configuration permissions are not 0600")
					}
				}
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if address == "" {
		t.Fatal("executable helper did not spawn its child listener")
	}
	conn, err := net.DialTimeout("tcp", address, time.Second)
	if err != nil {
		t.Fatal("helper child was not reachable before stop", err)
	}
	conn.Close()
	if stopped, err := m.Stop(p.ID); err != nil || stopped.State != "stopped" {
		t.Fatal("manager did not reap stopped process", stopped, err)
	}
	if conn, err := net.DialTimeout("tcp", address, 200*time.Millisecond); err == nil {
		conn.Close()
		t.Fatal("stopping the engine left its child process alive")
	}
	m.Close()
	if _, err := m.Start(p); err == nil {
		t.Fatal("closed manager allowed another process")
	}
	registry := NewManager(data)
	defer registry.Close()
	installed := false
	for _, entry := range registry.Catalog() {
		installed = installed || entry.ID == "xray" && entry.Installed
	}
	if !installed {
		t.Fatal("verified executable registration was not persisted")
	}
	file, err := os.OpenFile(binary, os.O_WRONLY|os.O_APPEND, 0700)
	if err != nil {
		t.Fatal(err)
	}
	file.WriteString("tampered")
	file.Close()
	if _, err := registry.Start(p); err == nil {
		t.Fatal("modified registered executable was launched")
	}
}

func TestLogScrubberHandlesSplitSecretsAndBoundedOutput(t *testing.T) {
	p := profileForTests()
	p.Secret = "split-secret"
	log := newRedactingLog(p, "")
	log.Write([]byte("credentials=split-"))
	log.Write([]byte("secret\npassword=not-in-profile\nhttps://alice:other-password@example.test/?key=secret\n"))
	log.Write([]byte(strings.Repeat("x", 100000) + "\n"))
	for i := 0; i < 80; i++ {
		log.Write([]byte("bounded\n"))
	}
	log.finish()
	lines := log.snapshot()
	if len(lines) != 64 || len(log.pending) != 0 {
		t.Fatal("child log memory was not bounded")
	}
	log = newRedactingLog(p, "")
	log.Write([]byte("credentials=split-"))
	log.Write([]byte("secret\npassword=not-in-profile\nhttps://alice:other-password@example.test/?key=secret\n"))
	for _, line := range log.snapshot() {
		if strings.Contains(line, "split-secret") || strings.Contains(line, "not-in-profile") || strings.Contains(line, "other-password") {
			t.Fatal("split or unrecognized secret exposed in logs", line)
		}
	}
}
