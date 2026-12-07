package panelbridge

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	fixtureUser = "private-manager-user"
	fixturePass = "private-password-&=+#"
	fixtureCode = "123456"
	fixtureUUID = "01234567-89ab-cdef-0123-456789abcdef"
	fixtureKey  = "private-wireguard-key"
	fixtureCSRF = "fixture-CSRF-token"
)

type fixtureOptions struct {
	prefix       string
	csrf         bool
	modernStatus bool
	loginCount   *atomic.Int32
	before       func(http.ResponseWriter, *http.Request) bool
}

func authenticatedFixture(t *testing.T, opts fixtureOptions) *httptest.Server {
	t.Helper()
	prefix := strings.TrimSuffix(opts.prefix, "/")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if opts.before != nil && opts.before(w, r) {
			return
		}
		switch r.URL.Path {
		case prefix + "/csrf-token":
			if !opts.csrf {
				http.NotFound(w, r)
				return
			}
			if r.Method != http.MethodGet {
				t.Errorf("CSRF request method = %s", r.Method)
			}
			http.SetCookie(w, &http.Cookie{Name: "csrf-session", Value: "prelogin", Path: prefix + "/", HttpOnly: true})
			writeFixtureJSON(t, w, map[string]any{"success": true, "obj": fixtureCSRF})
			return
		case prefix + "/login":
			if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
				t.Errorf("login did not use POST form")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if _, err := r.Cookie("3x-ui"); err == nil {
				t.Error("a session cookie leaked from an earlier inspection")
				w.WriteHeader(http.StatusForbidden)
				return
			}
			if opts.csrf {
				if _, err := r.Cookie("csrf-session"); err != nil || r.Header.Get("X-CSRF-Token") != fixtureCSRF {
					t.Error("login did not include CSRF token and prelogin cookie")
					w.WriteHeader(http.StatusForbidden)
					return
				}
			}
			if err := r.ParseForm(); err != nil || r.PostForm.Get("username") != fixtureUser || r.PostForm.Get("password") != fixturePass || r.PostForm.Get("twoFactorCode") != fixtureCode {
				t.Error("login form did not preserve credentials")
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if r.URL.RawQuery != "" {
				t.Error("login credentials appeared in the URL")
			}
			if opts.loginCount != nil {
				opts.loginCount.Add(1)
			}
			http.SetCookie(w, &http.Cookie{Name: "3x-ui", Value: "authenticated-session", Path: prefix + "/", HttpOnly: true})
			writeFixtureJSON(t, w, map[string]any{"success": true, "msg": "logged in"})
			return
		}
		cookie, err := r.Cookie("3x-ui")
		if err != nil || cookie.Value != "authenticated-session" {
			t.Error("read-only request lacked authenticated cookie")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case prefix + "/panel/api/inbounds/list":
			if r.Method != http.MethodGet {
				t.Errorf("inventory method = %s", r.Method)
			}
			writeFixtureJSON(t, w, map[string]any{"success": true, "obj": fixtureRows()})
		case prefix + "/server/status":
			if opts.modernStatus {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if r.Method != http.MethodPost {
				t.Errorf("legacy status method = %s", r.Method)
			}
			writeFixtureJSON(t, w, map[string]any{"success": true, "obj": map[string]any{"xray": map[string]any{"version": "25.9.11", "state": "running", "errorMsg": fixtureKey}}})
		case prefix + "/panel/api/server/status":
			if !opts.modernStatus || r.Method != http.MethodGet {
				t.Error("unexpected modern status request")
			}
			writeFixtureJSON(t, w, map[string]any{"success": true, "obj": map[string]any{"panelVersion": "v3.0.0", "xray": map[string]any{"state": "running", "errorMsg": fixturePass}}})
		default:
			t.Errorf("unexpected route %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	return server
}

func fixtureRequest(base string) Request {
	return Request{BaseURL: base, Username: fixtureUser, Password: fixturePass, TwoFactorCode: fixtureCode}
}

func fixtureRows() []map[string]any {
	return []map[string]any{{
		"id": 7, "remark": "Existing VLESS inbound", "protocol": "vless", "listen": "::", "port": 443,
		"enable": true, "up": int64(4_294_967_296), "down": int64(5_294_967_296), "total": int64(109_951_162_7776),
		"settings":       `{"clients":[{"id":"` + fixtureUUID + `","password":"` + fixtureKey + `"},{"id":"other-secret-id","enable":false}]}`,
		"streamSettings": `{"realitySettings":{"privateKey":"` + fixtureKey + `"}}`,
		"clientStats":    []map[string]any{{"email": "private-email", "password": fixturePass}},
	}}
}

func writeFixtureJSON(t *testing.T, w http.ResponseWriter, value any) {
	t.Helper()
	if err := json.NewEncoder(w).Encode(value); err != nil {
		t.Errorf("fixture encoding: %v", err)
	}
}

func assertSanitized(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("expected inspection failure")
	}
	for _, secret := range []string{fixtureUser, fixturePass, fixtureCode, fixtureUUID, fixtureKey, "private-path-secret", "upstream-private-message"} {
		if strings.Contains(err.Error(), secret) {
			t.Errorf("error contains private fixture data: %q", err)
		}
	}
}

func TestInspectAuthenticatedPathPrefixedInventory(t *testing.T) {
	for _, tc := range []struct {
		name, prefix, suffix string
		modern, csrf         bool
	}{
		{name: "legacy", prefix: "/private-path-secret", suffix: "/"},
		{name: "modern with CSRF", prefix: "/private-path-secret", modern: true, csrf: true},
		{name: "root base", modern: true},
		{name: "encoded base", prefix: "/space path", suffix: "/", modern: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logins atomic.Int32
			server := authenticatedFixture(t, fixtureOptions{prefix: tc.prefix, csrf: tc.csrf, modernStatus: tc.modern, loginCount: &logins})
			base := server.URL + strings.ReplaceAll(tc.prefix, " ", "%20") + tc.suffix
			for range 2 {
				report, err := Inspect(context.Background(), fixtureRequest(base))
				if err != nil {
					t.Fatal(err)
				}
				if len(report.Inbounds) != 1 {
					t.Fatalf("inbound count = %d", len(report.Inbounds))
				}
				inbound := report.Inbounds[0]
				if inbound.ID != 7 || inbound.ClientCount != 2 || !inbound.Enabled || inbound.Port != 443 || inbound.UploadBytes != 4_294_967_296 || inbound.DownloadBytes != 5_294_967_296 || inbound.TotalBytes != 109_951_162_7776 {
					t.Errorf("incorrect inventory summary: %+v", inbound)
				}
				if tc.modern && report.Version != "v3.0.0" || !tc.modern && report.Version != "" {
					t.Errorf("panel version = %q", report.Version)
				}
				encoded, err := json.Marshal(report)
				if err != nil {
					t.Fatal(err)
				}
				for _, forbidden := range []string{fixtureUser, fixturePass, fixtureCode, fixtureUUID, fixtureKey, "other-secret-id", "private-email", "settings", "clientStats", "healthy", "running"} {
					if strings.Contains(string(encoded), forbidden) {
						t.Errorf("report contains excluded data %q", forbidden)
					}
				}
			}
			if logins.Load() != 2 {
				t.Errorf("expected separate authenticated sessions; logins = %d", logins.Load())
			}
		})
	}
}

func TestInspectCountsConfiguredAccountsAndPeers(t *testing.T) {
	for _, settings := range []string{
		`{"accounts":[{"user":"private","pass":"secret"}]}`,
		`{"peers":[{"privateKey":"secret","publicKey":"public"}]}`,
	} {
		t.Run(settings[:10], func(t *testing.T) {
			server := authenticatedFixture(t, fixtureOptions{before: func(w http.ResponseWriter, r *http.Request) bool {
				if r.URL.Path != "/panel/api/inbounds/list" {
					return false
				}
				rows := fixtureRows()
				rows[0]["settings"] = settings
				writeFixtureJSON(t, w, map[string]any{"success": true, "obj": rows})
				return true
			}})
			report, err := Inspect(context.Background(), fixtureRequest(server.URL))
			if err != nil {
				t.Fatal(err)
			}
			if report.Inbounds[0].ClientCount != 1 {
				t.Errorf("client count = %d", report.Inbounds[0].ClientCount)
			}
		})
	}
}

func TestInspectRejectsInsecureAndMalformedURLs(t *testing.T) {
	for _, base := range []string{
		"http://example.com/private-path-secret/", "http://192.168.1.1/", "http://localhost/",
		"http://127.0.0.1.example.com/", "http://2130706433/", "http://0x7f000001/",
		"https://private-manager-user:private-password@example.com/", "https://example.com/?password=private-password",
		"https://example.com/#private-path-secret", "https://example.com/%2e%2e/", "https://example.com/a/../b/",
		"https://example.com:0/", "https://example.com:65536/", "https://example.com:bad/", "https://example.com:/",
		"https://example.com/%5cprivate-path-secret/", "https://example.com/%0aprivate-path-secret/",
		"file:///private-path-secret", "//example.com/", " https://example.com/", "https:///private-path-secret/",
	} {
		t.Run(base, func(t *testing.T) {
			_, err := Inspect(context.Background(), fixtureRequest(base))
			assertSanitized(t, err)
		})
	}
	for _, base := range []string{"http://127.0.0.1:12345/", "http://127.2.3.4/", "http://[::1]:12345/", "https://panel.example/private-prefix/"} {
		if _, err := validateRequest(fixtureRequest(base)); err != nil {
			t.Errorf("valid base rejected: %s: %v", base, err)
		}
	}
}

func TestInspectRejectsUntrustedTLSBeforeCredentials(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests.Add(1) }))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	t.Cleanup(server.Close)
	_, err := Inspect(context.Background(), fixtureRequest(server.URL))
	assertSanitized(t, err)
	if !strings.Contains(err.Error(), "certificate verification") {
		t.Errorf("expected certificate validation failure, got %v", err)
	}
	if requests.Load() != 0 {
		t.Error("credentials or HTTP requests reached an untrusted TLS server")
	}
}

func TestInspectDoesNotFollowRedirectsOrLeakCredentials(t *testing.T) {
	var destinationHits atomic.Int32
	destination := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { destinationHits.Add(1) }))
	t.Cleanup(destination.Close)
	for _, redirectAt := range []string{"/login", "/panel/api/inbounds/list"} {
		for _, sameOrigin := range []bool{false, true} {
			t.Run(redirectAt+map[bool]string{true: " same-origin", false: " cross-origin"}[sameOrigin], func(t *testing.T) {
				server := authenticatedFixture(t, fixtureOptions{before: func(w http.ResponseWriter, r *http.Request) bool {
					if r.URL.Path == "/mutating-get" {
						destinationHits.Add(1)
						return true
					}
					if r.URL.Path != redirectAt {
						return false
					}
					location := destination.URL + "/private-path-secret?password=" + fixtureUser
					if sameOrigin {
						location = "/mutating-get?password=" + fixtureUser
					}
					http.Redirect(w, r, location, http.StatusTemporaryRedirect)
					return true
				}})
				_, err := Inspect(context.Background(), fixtureRequest(server.URL))
				assertSanitized(t, err)
				if !errors.Is(err, errRedirect) {
					t.Errorf("expected rejected redirect, got %v", err)
				}
			})
		}
	}
	if destinationHits.Load() != 0 {
		t.Errorf("redirect destination received %d requests", destinationHits.Load())
	}
}

func TestInspectHonorsDeadlineAndCancellation(t *testing.T) {
	for _, alreadyCanceled := range []bool{false, true} {
		t.Run(map[bool]string{true: "canceled", false: "deadline"}[alreadyCanceled], func(t *testing.T) {
			server := authenticatedFixture(t, fixtureOptions{before: func(w http.ResponseWriter, r *http.Request) bool {
				if r.URL.Path != "/login" {
					return false
				}
				select {
				case <-r.Context().Done():
				case <-time.After(2 * time.Second):
				}
				return true
			}})
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			want := context.DeadlineExceeded
			if alreadyCanceled {
				cancel()
				want = context.Canceled
			}
			start := time.Now()
			_, err := Inspect(ctx, fixtureRequest(server.URL))
			assertSanitized(t, err)
			if !errors.Is(err, want) {
				t.Errorf("expected %v, got %v", want, err)
			}
			if time.Since(start) > time.Second {
				t.Error("inspection did not stop promptly")
			}
		})
	}
}

func TestInspectNeverReflectsRemoteFailures(t *testing.T) {
	for _, route := range []string{"/csrf-token", "/login", "/panel/api/inbounds/list", "/server/status"} {
		for _, status := range []int{http.StatusOK, http.StatusUnauthorized, http.StatusInternalServerError} {
			t.Run(route+http.StatusText(status), func(t *testing.T) {
				server := authenticatedFixture(t, fixtureOptions{before: func(w http.ResponseWriter, r *http.Request) bool {
					if r.URL.Path != route {
						return false
					}
					w.WriteHeader(status)
					writeFixtureJSON(t, w, map[string]any{"success": false, "msg": fixtureUser + fixturePass + fixtureCode + fixtureUUID + fixtureKey + "upstream-private-message"})
					return true
				}})
				_, err := Inspect(context.Background(), fixtureRequest(server.URL))
				assertSanitized(t, err)
			})
		}
	}
}

func TestInspectRejectsMalformedInventory(t *testing.T) {
	cases := map[string]any{
		"null array":        map[string]any{"success": true, "obj": nil},
		"missing success":   map[string]any{"obj": fixtureRows()},
		"wrong object type": map[string]any{"success": true, "obj": map[string]any{"settings": fixtureKey}},
		"missing fields":    map[string]any{"success": true, "obj": []map[string]any{{"id": 1}}},
	}
	for name, update := range map[string]map[string]any{
		"invalid port":       {"port": fixturePass},
		"overflow bytes":     {"up": json.Number("9223372036854775808")},
		"negative bytes":     {"down": -1},
		"invalid settings":   {"settings": fixtureKey},
		"null settings":      {"settings": "null"},
		"invalid clients":    {"settings": `{"clients":["` + fixtureKey + `"]}`},
		"null client record": {"settings": `{"clients":[null]}`},
		"non-array clients":  {"settings": `{"clients":{"password":"` + fixtureKey + `"}}`},
	} {
		rows := fixtureRows()
		for key, value := range update {
			rows[0][key] = value
		}
		cases[name] = map[string]any{"success": true, "obj": rows}
	}
	rows := fixtureRows()
	cases["duplicate IDs"] = map[string]any{"success": true, "obj": append(rows, rows[0])}
	for name, payload := range cases {
		t.Run(name, func(t *testing.T) {
			server := authenticatedFixture(t, fixtureOptions{before: func(w http.ResponseWriter, r *http.Request) bool {
				if r.URL.Path != "/panel/api/inbounds/list" {
					return false
				}
				writeFixtureJSON(t, w, payload)
				return true
			}})
			report, err := Inspect(context.Background(), fixtureRequest(server.URL))
			assertSanitized(t, err)
			if len(report.Inbounds) != 0 {
				t.Error("malformed response produced partial inventory")
			}
		})
	}
	server := authenticatedFixture(t, fixtureOptions{before: func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/panel/api/inbounds/list" {
			return false
		}
		_, _ = io.WriteString(w, `{"success":true,"obj":[]}`+fixturePass)
		return true
	}})
	_, err := Inspect(context.Background(), fixtureRequest(server.URL))
	assertSanitized(t, err)
}

func TestInspectEnforcesResponseLimitsWithoutContentLength(t *testing.T) {
	for _, tc := range []struct {
		route string
		limit int
	}{
		{route: "/login", limit: maxSmallBytes},
		{route: "/panel/api/inbounds/list", limit: maxResponseBytes},
		{route: "/server/status", limit: maxStatusBytes},
	} {
		t.Run(tc.route, func(t *testing.T) {
			server := authenticatedFixture(t, fixtureOptions{before: func(w http.ResponseWriter, r *http.Request) bool {
				if r.URL.Path != tc.route {
					return false
				}
				w.(http.Flusher).Flush()
				_, _ = io.WriteString(w, strings.Repeat("x", tc.limit+1))
				return true
			}})
			_, err := Inspect(context.Background(), fixtureRequest(server.URL))
			assertSanitized(t, err)
			if !strings.Contains(err.Error(), "size limit") {
				t.Errorf("expected size limit error, got %v", err)
			}
		})
	}
}

func TestInspectEmptyInventoryAndUnavailableStatus(t *testing.T) {
	server := authenticatedFixture(t, fixtureOptions{before: func(w http.ResponseWriter, r *http.Request) bool {
		switch r.URL.Path {
		case "/panel/api/inbounds/list":
			writeFixtureJSON(t, w, map[string]any{"success": true, "obj": []any{}})
			return true
		case "/server/status", "/panel/api/server/status":
			w.WriteHeader(http.StatusNotFound)
			return true
		}
		return false
	}})
	report, err := Inspect(context.Background(), fixtureRequest(server.URL))
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(report)
	if string(encoded) != `{"inbounds":[]}` {
		t.Errorf("empty inventory = %s", encoded)
	}
}
