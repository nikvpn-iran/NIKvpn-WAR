package server

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/nikvpn-iran/nikvpn-war/internal/engine"
	"github.com/nikvpn-iran/nikvpn-war/internal/model"
	"github.com/nikvpn-iran/nikvpn-war/internal/store"
)

type fixture struct {
	handler http.Handler
	store   *store.Store
	dir     string
	cookie  *http.Cookie
	host    string
}

func setup(t *testing.T, remote bool) *fixture {
	t.Helper()
	dir := t.TempDir()
	s, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	m := engine.NewManager(dir)
	t.Cleanup(m.Close)
	options := Options{ListenAddr: "127.0.0.1:8787", ProxyAddress: "127.0.0.1:10870"}
	host := "127.0.0.1:8787"
	if remote {
		options.ListenAddr = "0.0.0.0:8787"
		options.AdminPassword = "remote river amber marble 42"
		host = "192.0.2.10:8787"
	}
	f := &fixture{handler: New(s, m, fstest.MapFS{"index.html": &fstest.MapFile{Data: []byte("<!doctype html><title>nikvpn-war</title>")}}, options), store: s, dir: dir, host: host}
	return f
}

func (f *fixture) request(method, endpoint string, body any) *httptest.ResponseRecorder {
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			panic(err)
		}
		reader = bytes.NewReader(encoded)
	}
	req := httptest.NewRequest(method, "http://"+f.host+endpoint, reader)
	req.Header.Set("Origin", "http://"+f.host)
	if method != http.MethodGet && method != http.MethodHead {
		req.Header.Set("Content-Type", "application/json")
	}
	if f.cookie != nil {
		req.AddCookie(f.cookie)
	}
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, req)
	return w
}

func (f *fixture) bootstrap(t *testing.T) {
	t.Helper()
	w := f.request(http.MethodGet, "/api/state", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("bootstrap status %d: %s", w.Code, w.Body)
	}
	for _, cookie := range w.Result().Cookies() {
		if cookie.Name == cookieName {
			f.cookie = cookie
		}
	}
	if f.cookie == nil || !f.cookie.HttpOnly || f.cookie.SameSite != http.SameSiteStrictMode {
		t.Fatal("local bootstrap did not issue a protected session cookie")
	}
}

func validProfile() model.Profile {
	return model.Profile{Name: "trusted existing proxy", Engine: "tor", Role: "client", ProxyURL: "socks5://user:private-proxy-secret@127.0.0.1:9050", Secret: "profile-private-secret", Enabled: true}
}

func create(t *testing.T, f *fixture, p model.Profile) model.Profile {
	t.Helper()
	w := f.request(http.MethodPost, "/api/profiles", p)
	if w.Code != http.StatusCreated {
		t.Fatalf("create profile: %d %s", w.Code, w.Body)
	}
	if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestHostOriginAndSessionDefense(t *testing.T) {
	f := setup(t, false)
	if w := f.request(http.MethodPost, "/api/profiles", validProfile()); w.Code != http.StatusUnauthorized {
		t.Fatalf("mutation without bootstrap = %d", w.Code)
	}
	for _, host := range []string{"attacker.example:8787", "127.0.0.1.evil.example:8787", "127.0.0.1:9999", "localhost.:8787"} {
		req := httptest.NewRequest(http.MethodGet, "http://"+host+"/api/state", nil)
		w := httptest.NewRecorder()
		f.handler.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden || len(w.Result().Cookies()) != 0 {
			t.Errorf("Host %q bypassed gate: %d", host, w.Code)
		}
	}
	f.bootstrap(t)
	for _, origin := range []string{"https://127.0.0.1:8787", "http://evil.example", "null", "http://127.0.0.1:8787.evil.example"} {
		req := httptest.NewRequest(http.MethodDelete, "http://"+f.host+"/api/events", nil)
		req.AddCookie(f.cookie)
		req.Header.Set("Origin", origin)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		f.handler.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Errorf("Origin %q bypassed gate: %d", origin, w.Code)
		}
	}
	req := httptest.NewRequest(http.MethodGet, "http://"+f.host+"/api/state", nil)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	req.AddCookie(f.cookie)
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatal("cross-site fetch allowed")
	}
	req = httptest.NewRequest(http.MethodDelete, "http://"+f.host+"/api/events", strings.NewReader("{}"))
	req.AddCookie(f.cookie)
	req.Header.Set("Content-Type", "text/plain")
	w = httptest.NewRecorder()
	f.handler.ServeHTTP(w, req)
	if w.Code != http.StatusUnsupportedMediaType {
		t.Fatal("simple form-compatible mutation content type accepted")
	}
	if w.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("broad CORS is enabled")
	}
}

func TestRemoteLoginAndLogout(t *testing.T) {
	f := setup(t, true)
	if w := f.request(http.MethodGet, "/api/state", nil); w.Code != http.StatusUnauthorized || len(w.Result().Cookies()) != 0 {
		t.Fatal("remote state bootstrapped unauthenticated")
	}
	if w := f.request(http.MethodGet, "/api/health", nil); w.Code != http.StatusOK || strings.Contains(w.Body.String(), "profiles") {
		t.Fatal("public health is unavailable or discloses state")
	}
	if w := f.request(http.MethodPost, "/api/login", map[string]string{"password": "incorrect password long enough"}); w.Code != http.StatusUnauthorized {
		t.Fatal("wrong admin password accepted")
	}
	w := f.request(http.MethodPost, "/api/login", map[string]string{"password": "remote river amber marble 42"})
	if w.Code != http.StatusOK {
		t.Fatalf("login = %d %s", w.Code, w.Body)
	}
	for _, c := range w.Result().Cookies() {
		if c.Name == cookieName {
			f.cookie = c
		}
	}
	if f.cookie == nil {
		t.Fatal("login did not create a session")
	}
	if w = f.request(http.MethodGet, "/api/state", nil); w.Code != http.StatusOK {
		t.Fatal("authenticated state denied")
	}
	if w = f.request(http.MethodPost, "/api/logout", nil); w.Code != http.StatusOK {
		t.Fatal("logout failed")
	}
	if w = f.request(http.MethodGet, "/api/state", nil); w.Code != http.StatusUnauthorized {
		t.Fatal("revoked session still accepted")
	}
	h := New(f.store, engine.NewManager(f.dir), nil, Options{ListenAddr: "0.0.0.0:8787"})
	req := httptest.NewRequest(http.MethodGet, "http://192.0.2.10:8787/api/state", nil)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatal("remote binding without a password is enabled")
	}
}

func TestProfileNodeSettingsCRUDPersistAndValidate(t *testing.T) {
	f := setup(t, false)
	f.bootstrap(t)
	p := create(t, f, validProfile())
	if p.ID == "" || p.CreatedAt == "" {
		t.Fatal("server metadata missing")
	}
	p.Name = "updated profile"
	if w := f.request(http.MethodPut, "/api/profiles/"+p.ID, p); w.Code != http.StatusOK {
		t.Fatalf("update profile: %s", w.Body)
	}
	bad := p
	bad.Port = 70000
	if w := f.request(http.MethodPut, "/api/profiles/"+p.ID, bad); w.Code != http.StatusUnprocessableEntity {
		t.Fatal("invalid port accepted")
	}
	if w := f.request(http.MethodPost, "/api/profiles/"+p.ID+"/activate", nil); w.Code != http.StatusOK {
		t.Fatalf("activation: %s", w.Body)
	}
	s := f.store.Snapshot()
	s.Settings.Theme = "light"
	if w := f.request(http.MethodPut, "/api/settings", s.Settings); w.Code != http.StatusOK {
		t.Fatalf("settings: %s", w.Body)
	}
	w := f.request(http.MethodPost, "/api/nodes", model.Node{Name: "my node", Host: "example.com", Port: 22, User: "root"})
	if w.Code != http.StatusCreated {
		t.Fatalf("node create: %s", w.Body)
	}
	var node model.Node
	if err := json.Unmarshal(w.Body.Bytes(), &node); err != nil {
		t.Fatal(err)
	}
	node.Name = "renamed node"
	if w = f.request(http.MethodPut, "/api/nodes/"+node.ID, node); w.Code != http.StatusOK {
		t.Fatalf("node update: %s", w.Body)
	}
	opened, err := store.Open(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := opened.Snapshot(); len(got.Profiles) != 1 || got.Profiles[0].Name != p.Name || got.Settings.Theme != "light" || got.Settings.ActiveProfileID != p.ID || len(got.Nodes) != 1 {
		t.Fatal("CRUD was not persisted")
	}
	w = f.request(http.MethodGet, "/api/state", nil)
	if w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Body.String(), `"proxyAddress":"127.0.0.1:10870"`) {
		t.Fatal("authenticated state is cached or lacks gateway address")
	}
	if w = f.request(http.MethodDelete, "/api/nodes/"+node.ID, nil); w.Code != http.StatusOK {
		t.Fatal("delete node failed")
	}
	if w = f.request(http.MethodDelete, "/api/profiles/"+p.ID, nil); w.Code != http.StatusOK {
		t.Fatal("delete profile failed")
	}
	if f.store.Snapshot().Settings.ActiveProfileID != "" {
		t.Fatal("delete left dangling active profile")
	}
	if w = f.request(http.MethodDelete, "/api/profiles/"+p.ID, nil); w.Code != http.StatusNotFound {
		t.Fatal("missing delete should be 404")
	}
	if w = f.request(http.MethodDelete, "/api/events", nil); w.Code != http.StatusOK {
		t.Fatal("clear events failed")
	}
	w = f.request(http.MethodGet, "/api/events", nil)
	if strings.TrimSpace(w.Body.String()) != "[]" {
		t.Fatal("empty history must be an array")
	}
}

func TestBackupRestoreAndOfflineNeverExposeProfileSecrets(t *testing.T) {
	f := setup(t, false)
	f.bootstrap(t)
	p := create(t, f, validProfile())
	if w := f.request(http.MethodPost, "/api/backup", map[string]string{"passphrase": "short"}); w.Code != http.StatusUnprocessableEntity {
		t.Fatal("weak backup password accepted")
	}
	w := f.request(http.MethodPost, "/api/backup", map[string]string{"passphrase": "portable river amber marble 42"})
	if w.Code != http.StatusOK {
		t.Fatalf("backup: %s", w.Body)
	}
	backup := append([]byte{}, w.Body.Bytes()...)
	if bytes.Contains(backup, []byte(p.Secret)) || bytes.Contains(backup, []byte("private-proxy-secret")) {
		t.Fatal("backup leaked plaintext secrets")
	}
	if w = f.request(http.MethodDelete, "/api/profiles/"+p.ID, nil); w.Code != http.StatusOK {
		t.Fatal("delete before restore failed")
	}
	w = f.request(http.MethodPost, "/api/restore", map[string]string{"passphrase": "portable river amber marble 42", "data": base64.StdEncoding.EncodeToString(backup)})
	if w.Code != http.StatusOK || len(f.store.Snapshot().Profiles) != 1 {
		t.Fatalf("restore: %d %s", w.Code, w.Body)
	}
	backup[len(backup)-1] ^= 1
	w = f.request(http.MethodPost, "/api/restore", map[string]string{"passphrase": "portable river amber marble 42", "data": base64.StdEncoding.EncodeToString(backup)})
	if w.Code != http.StatusUnprocessableEntity || len(f.store.Snapshot().Profiles) != 1 {
		t.Fatal("tampered restore accepted or changed state")
	}
	w = f.request(http.MethodGet, "/api/offline", nil)
	if w.Code != http.StatusOK {
		t.Fatal("offline bundle unavailable")
	}
	zr, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	if len(zr.File) < 4 {
		t.Fatal("offline guide/catalog/templates missing")
	}
	for _, entry := range zr.File {
		if strings.Contains(entry.Name, "..") || strings.HasPrefix(entry.Name, "/") {
			t.Fatal("unsafe ZIP member")
		}
		file, err := entry.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(file)
		file.Close()
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(data, []byte(p.Secret)) || bytes.Contains(data, []byte("private-proxy-secret")) {
			t.Fatalf("offline ZIP leaked secrets in %s", entry.Name)
		}
	}
	for _, event := range f.store.Snapshot().Events {
		if strings.Contains(event.Message, p.Secret) || strings.Contains(event.Message, "private-proxy-secret") {
			t.Fatal("event leaked secret")
		}
	}
}

func TestStrictJSONBodyLimitAndEnginePathPolicy(t *testing.T) {
	f := setup(t, false)
	f.bootstrap(t)
	for _, body := range []string{`{"name":"n","unknown":true}`, `{} {}`, `{"name":`} {
		req := httptest.NewRequest(http.MethodPost, "http://"+f.host+"/api/profiles", strings.NewReader(body))
		req.AddCookie(f.cookie)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		f.handler.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Errorf("invalid body accepted: %d", w.Code)
		}
	}
	req := httptest.NewRequest(http.MethodPost, "http://"+f.host+"/api/profiles", strings.NewReader(strings.Repeat(" ", 2<<20+1)))
	req.AddCookie(f.cookie)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, req)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("large body status %d", w.Code)
	}
	outside := filepath.Join(t.TempDir(), "untrusted.exe")
	if err := os.WriteFile(outside, []byte("not an engine"), 0600); err != nil {
		t.Fatal(err)
	}
	w = f.request(http.MethodPost, "/api/engines/verify", map[string]string{"engineId": "xray", "path": outside, "sha256": strings.Repeat("0", 64)})
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatal("executable outside approved dir accepted")
	}
}

func TestEmergencyDoesNotSelectTCPAndRawForwarderCannotActivate(t *testing.T) {
	f := setup(t, false)
	f.bootstrap(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()
	port := listener.Addr().(*net.TCPAddr).Port
	p := create(t, f, model.Profile{Name: "raw forwarder", Engine: "dnstt", Role: "client", Host: "127.0.0.1", Port: port, LocalPort: port, Enabled: true})
	if w := f.request(http.MethodPost, "/api/profiles/"+p.ID+"/activate", nil); w.Code != http.StatusUnprocessableEntity {
		t.Fatal("raw forwarder activated as SOCKS proxy")
	}
	settings := f.store.Snapshot().Settings
	settings.AutoFailover = true
	if w := f.request(http.MethodPut, "/api/settings", settings); w.Code != http.StatusOK {
		t.Fatal("enable failover failed")
	}
	w := f.request(http.MethodPost, "/api/emergency", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("emergency: %d %s", w.Code, w.Body)
	}
	var result struct {
		Results  []model.ProbeResult `json:"results"`
		Selected string              `json:"selectedProfileId"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Results) != 1 || result.Results[0].Status != "reachable" || result.Selected != "" || f.store.Snapshot().Settings.ActiveProfileID != "" {
		t.Fatalf("TCP reachability treated as health: %+v", result)
	}
	if w := f.request(http.MethodPost, "/api/probes", map[string]any{"kind": "tcp", "host": "127.0.0.1", "port": port}); w.Code != http.StatusOK || strings.Contains(w.Body.String(), `"status":"healthy"`) {
		t.Fatal("TCP probe claimed tunnel health")
	}
}

func TestNativeImportAndConfigRoundtrip(t *testing.T) {
	f := setup(t, false)
	f.bootstrap(t)
	text := `{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"example.com","port":443,"users":[{"id":"9cbef3b7-6d06-43b3-ad8e-bd1465c82161","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"example.com"}}}]}`
	w := f.request(http.MethodPost, "/api/profiles/import", map[string]string{"text": text, "name": "native config"})
	if w.Code != http.StatusOK {
		t.Fatalf("import: %d %s", w.Code, w.Body)
	}
	var imported struct {
		Profiles []model.Profile `json:"profiles"`
		Errors   []string        `json:"errors"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &imported); err != nil {
		t.Fatal(err)
	}
	if len(imported.Profiles) != 1 || len(imported.Errors) != 0 {
		t.Fatalf("native import result: %s", w.Body)
	}
	w = f.request(http.MethodGet, "/api/profiles/"+imported.Profiles[0].ID+"/config?role=client", nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "vless") {
		t.Fatalf("generate config: %d %s", w.Code, w.Body)
	}
}
