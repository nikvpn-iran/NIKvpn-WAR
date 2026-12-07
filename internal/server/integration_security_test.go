package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/nikvpn-iran/nikvpn-war/internal/engine"
	"github.com/nikvpn-iran/nikvpn-war/internal/model"
)

func TestConfiguredHTTPSProxyRequiresLoginAndSecureSession(t *testing.T) {
	f := setup(t, false)
	m := engine.NewManager(f.dir)
	t.Cleanup(m.Close)
	h := New(f.store, m, fstest.MapFS{"index.html": &fstest.MapFile{Data: []byte("panel")}}, Options{ListenAddr: f.host, PublicOrigin: "https://panel.example:443/", AdminPassword: "river copper lavender moon 42"})
	request := func(method, endpoint, origin string, body []byte, cookie *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://panel.example"+endpoint, bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := request("GET", "/api/state", "", nil, nil); w.Code != http.StatusUnauthorized || len(w.Result().Cookies()) != 0 {
		t.Fatalf("reverse proxy bypassed password: %d", w.Code)
	}
	w := request("POST", "/api/login", "https://panel.example", []byte(`{"password":"river copper lavender moon 42"}`), nil)
	if w.Code != http.StatusOK {
		t.Fatalf("proxied HTTPS login failed: %d %s", w.Code, w.Body)
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly {
		t.Fatal("proxied session lacks Secure/HttpOnly")
	}
	if w = request("GET", "/api/state", "https://panel.example", nil, cookies[0]); w.Code != http.StatusOK {
		t.Fatalf("proxied state: %s", w.Body)
	}
	if w = request("DELETE", "/api/events", "http://panel.example", []byte(`{}`), cookies[0]); w.Code != http.StatusForbidden {
		t.Fatal("plaintext origin accepted for configured HTTPS proxy")
	}
	if w = request("DELETE", "/api/events", "https://attacker.example", []byte(`{}`), cookies[0]); w.Code != http.StatusForbidden {
		t.Fatal("foreign origin accepted")
	}
	r := httptest.NewRequest("GET", "http://unknown.example/api/state", nil)
	r.Header.Set("X-Forwarded-Host", "panel.example")
	r.Header.Set("X-Forwarded-Proto", "https")
	r.AddCookie(cookies[0])
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatal("untrusted forwarded headers bypassed Host gate")
	}
}

func TestPublicOriginCannotPublishAnUnauthenticatedLocalPanel(t *testing.T) {
	f := setup(t, false)
	for _, origin := range []string{"https://panel.example", "http://panel.example", "https://user:secret@panel.example", "https://panel.example/path", "https://panel.example?secret=value"} {
		m := engine.NewManager(f.dir)
		h := New(f.store, m, nil, Options{ListenAddr: f.host, PublicOrigin: origin})
		r := httptest.NewRequest("GET", "http://"+f.host+"/api/state", nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		m.Close()
		if w.Code != http.StatusServiceUnavailable {
			t.Errorf("unsafe public origin config %q enabled local bootstrap: %d", origin, w.Code)
		}
	}
}

func TestNewExportRoutesStayAuthenticatedAndRejectBadInputs(t *testing.T) {
	f := setup(t, true)
	for _, route := range []string{"/api/cloud/export", "/api/nodes/missing/bundle", "/api/integrations/3x-ui/inspect"} {
		if w := f.request("POST", route, map[string]any{}); w.Code != http.StatusUnauthorized {
			t.Errorf("unauthenticated %s = %d", route, w.Code)
		}
	}
	f = setup(t, false)
	f.bootstrap(t)
	w := f.request("GET", "/api/cloud/providers", nil)
	var providers []struct {
		ID string `json:"id"`
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &providers) != nil || len(providers) < 4 {
		t.Fatalf("providers unavailable: %s", w.Body)
	}
	for _, upstream := range []string{"http://example.com", "https://127.0.0.1", "https://user:private-secret@example.com"} {
		w = f.request("POST", "/api/cloud/export", map[string]string{"provider": providers[0].ID, "upstream": upstream, "path": "/tunnel", "authKey": "private-relay-key-for-test"})
		if w.Code != http.StatusUnprocessableEntity {
			t.Fatalf("unsafe cloud upstream accepted: %d", w.Code)
		}
		if strings.Contains(w.Body.String(), "private-secret") || strings.Contains(w.Body.String(), "private-relay-key-for-test") {
			t.Fatal("validation leaked credentials")
		}
	}
	if w = f.request("POST", "/api/nodes/missing/bundle", map[string]any{"profileIds": []string{}}); w.Code != http.StatusNotFound {
		t.Fatal("missing node accepted")
	}
	p := validProfile()
	p.Enabled = false
	p = create(t, f, p)
	if w = f.request("POST", "/api/profiles/"+p.ID+"/activate", map[string]any{}); w.Code != http.StatusUnprocessableEntity {
		t.Fatal("disabled profile activated")
	}
	if f.store.Snapshot().Settings.ActiveProfileID != "" {
		t.Fatal("failed activation mutated selection")
	}
}

func TestSubscriptionImportsCanUseDistinctManagedListeners(t *testing.T) {
	f := setup(t, false)
	f.bootstrap(t)
	link := "vless://f7892240-e0b1-4a90-bca6-16f0d20634f0@example.com:443?security=tls&type=tcp&sni=example.com"
	ports := map[int]bool{}
	for _, text := range []string{link + "#first", link + "#second\n" + link + "#third"} {
		w := f.request("POST", "/api/profiles/import", map[string]string{"text": text})
		var result struct {
			Profiles []struct {
				ID        string `json:"id"`
				LocalPort int    `json:"localPort"`
			} `json:"profiles"`
		}
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &result) != nil || len(result.Profiles) == 0 {
			t.Fatalf("import failed: %s", w.Body)
		}
		for _, p := range result.Profiles {
			if p.LocalPort == 0 || ports[p.LocalPort] {
				t.Fatal("subscription profiles conflict on a local listener")
			}
			ports[p.LocalPort] = true
			config := f.request("GET", "/api/profiles/"+p.ID+"/config?role=client", nil)
			if config.Code != http.StatusOK || !strings.Contains(config.Body.String(), "xray-client.json") {
				t.Fatalf("assigned port cannot produce usable config: %s", config.Body)
			}
		}
	}
}

func TestEditedEndpointDoesNotInheritPriorHealthOrStaySelected(t *testing.T) {
	f := setup(t, false)
	f.bootstrap(t)
	p := create(t, f, validProfile())
	w := f.request("POST", "/api/profiles/"+p.ID+"/activate", map[string]any{})
	if w.Code != http.StatusOK {
		t.Fatalf("activate: %s", w.Body)
	}
	if err := f.store.Update(func(s *model.State) error {
		s.Results = append(s.Results, model.ProbeResult{ID: newID(), ProfileID: p.ID, Kind: "profile", Status: "healthy", Vantage: "tunnel", TestedAt: time.Now().UTC().Format(time.RFC3339Nano)})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	p.ProxyURL = "socks5://127.0.0.1:19051"
	w = f.request("PUT", "/api/profiles/"+p.ID, p)
	if w.Code != http.StatusOK {
		t.Fatalf("edit: %s", w.Body)
	}
	state := f.store.Snapshot()
	if state.Settings.ActiveProfileID != "" || len(state.Results) != 0 {
		t.Fatal("edited endpoint retained stale health or active route")
	}
	a := &api{store: f.store}
	old := p
	old.ProxyURL = validProfile().ProxyURL
	result := model.ProbeResult{ID: newID(), ProfileID: p.ID, Kind: "profile", Status: "healthy", Vantage: "tunnel", TestedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	if err := a.saveProfileResult(result, old); !errors.Is(err, errObservationStale) {
		t.Fatalf("obsolete in-flight observation accepted: %v", err)
	}
	if len(f.store.Snapshot().Results) != 0 {
		t.Fatal("stale observation changed saved measurements")
	}
}
