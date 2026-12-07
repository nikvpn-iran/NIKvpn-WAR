// Package server exposes the same-origin local connectivity API and embedded UI.
package server

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/nikvpn-iran/nikvpn-war/internal/engine"
	"github.com/nikvpn-iran/nikvpn-war/internal/model"
	"github.com/nikvpn-iran/nikvpn-war/internal/store"
)

type Options struct {
	Version      string
	ListenAddr   string
	ProxyAddress string
	// PublicOrigin is the exact HTTPS origin served by a trusted reverse proxy.
	// It enables password authentication even when the backend binds to loopback.
	PublicOrigin string
	// AdminPassword is required for a non-loopback listener. Main supplies it
	// from its explicit environment/flag configuration; it is never persisted.
	AdminPassword string
}

type api struct {
	store              *store.Store
	manager            *engine.Manager
	assets             fs.FS
	options            Options
	started            time.Time
	auth               *authenticator
	listenHost         string
	listenPort         string
	localOnly          bool
	configurationError string
	probeSlots         chan struct{}
	exportSlots        chan struct{}
	lifecycle          sync.Mutex
	publicOrigin       *url.URL
}

func New(s *store.Store, manager *engine.Manager, assets fs.FS, options Options) http.Handler {
	if options.Version == "" {
		options.Version = "0.1.0"
	}
	if options.ListenAddr == "" {
		options.ListenAddr = "127.0.0.1:8787"
	}
	a := &api{store: s, manager: manager, assets: assets, options: options, started: time.Now(), probeSlots: make(chan struct{}, 8), exportSlots: make(chan struct{}, 4)}
	var err error
	a.listenHost, a.listenPort, err = net.SplitHostPort(options.ListenAddr)
	if err != nil {
		a.configurationError = "invalid listener address"
	}
	ip := net.ParseIP(a.listenHost)
	a.localOnly = strings.EqualFold(a.listenHost, "localhost") || (ip != nil && ip.IsLoopback())
	if options.PublicOrigin != "" {
		a.publicOrigin, err = parsePublicOrigin(options.PublicOrigin)
		if err != nil {
			a.configurationError = err.Error()
		}
	}
	a.auth, err = newAuthenticator(options.AdminPassword, !a.localOnly || options.PublicOrigin != "")
	a.options.AdminPassword = ""
	if err != nil {
		a.configurationError = err.Error()
	}
	if s == nil || manager == nil {
		a.configurationError = "server dependencies are unavailable"
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "version": a.options.Version})
	})
	mux.HandleFunc("POST /api/login", a.login)
	mux.HandleFunc("POST /api/logout", a.logout)
	mux.HandleFunc("GET /api/state", a.state)
	mux.HandleFunc("POST /api/profiles", a.createProfile)
	mux.HandleFunc("PUT /api/profiles/{id}", a.updateProfile)
	mux.HandleFunc("DELETE /api/profiles/{id}", a.deleteProfile)
	mux.HandleFunc("POST /api/profiles/import", a.importProfiles)
	mux.HandleFunc("POST /api/profiles/{id}/start", a.startProfile)
	mux.HandleFunc("POST /api/profiles/{id}/stop", a.stopProfile)
	mux.HandleFunc("POST /api/profiles/{id}/probe", a.probeProfile)
	mux.HandleFunc("POST /api/profiles/{id}/activate", a.activateProfile)
	mux.HandleFunc("GET /api/profiles/{id}/config", a.profileConfig)
	mux.HandleFunc("POST /api/probes", a.runProbe)
	mux.HandleFunc("POST /api/emergency", a.emergency)
	mux.HandleFunc("POST /api/nodes", a.createNode)
	mux.HandleFunc("PUT /api/nodes/{id}", a.updateNode)
	mux.HandleFunc("DELETE /api/nodes/{id}", a.deleteNode)
	mux.HandleFunc("POST /api/nodes/{id}/bundle", a.nodeBundle)
	mux.HandleFunc("GET /api/cloud/providers", a.cloudProviders)
	mux.HandleFunc("POST /api/cloud/export", a.cloudExport)
	mux.HandleFunc("POST /api/integrations/3x-ui/inspect", a.inspectPanel)
	mux.HandleFunc("PUT /api/settings", a.updateSettings)
	mux.HandleFunc("GET /api/events", a.events)
	mux.HandleFunc("DELETE /api/events", a.clearEvents)
	mux.HandleFunc("POST /api/engines/verify", a.verifyEngine)
	mux.HandleFunc("POST /api/backup", a.backup)
	mux.HandleFunc("POST /api/restore", a.restore)
	mux.HandleFunc("GET /api/offline", a.offline)
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) { fail(w, http.StatusNotFound, "API endpoint not found") })
	mux.HandleFunc("/", a.asset)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
		}
		if !a.allowedHost(r.Host) {
			fail(w, http.StatusForbidden, "request Host is not an allowed listener address")
			return
		}
		if !a.sameOrigin(r) {
			fail(w, http.StatusForbidden, "cross-origin requests are not allowed")
			return
		}
		if a.configurationError != "" {
			fail(w, http.StatusServiceUnavailable, a.configurationError)
			return
		}
		isAPI := strings.HasPrefix(r.URL.Path, "/api/")
		mutation := r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions
		if isAPI && mutation {
			mediaType, _, parseErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if parseErr != nil || mediaType != "application/json" {
				fail(w, http.StatusUnsupportedMediaType, "API mutations require application/json")
				return
			}
			limit := int64(2 << 20)
			if r.URL.Path == "/api/profiles/import" {
				limit = 4 << 20
			}
			if r.URL.Path == "/api/restore" {
				limit = 24 << 20
			}
			if r.ContentLength > limit {
				fail(w, http.StatusRequestEntityTooLarge, "request body exceeds size limit")
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, limit)
		}
		public := r.URL.Path == "/api/health" || r.URL.Path == "/api/login"
		if isAPI && !public && !a.auth.valid(r) {
			if a.localOnly && !a.auth.passwordRequired && r.Method == http.MethodGet {
				if err := a.auth.issue(w, r, a.secureRequest(r)); err != nil {
					fail(w, http.StatusServiceUnavailable, "cannot create a local session")
					return
				}
			} else {
				fail(w, http.StatusUnauthorized, "authentication required")
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func fail(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}
func ok(w http.ResponseWriter) { writeJSON(w, http.StatusOK, map[string]bool{"ok": true}) }

func decode(w http.ResponseWriter, r *http.Request, dst any) bool {
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			fail(w, http.StatusRequestEntityTooLarge, "request body exceeds size limit")
		} else {
			fail(w, http.StatusBadRequest, "request must contain a valid JSON object with supported fields")
		}
		return false
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			fail(w, http.StatusRequestEntityTooLarge, "request body exceeds size limit")
		} else {
			fail(w, http.StatusBadRequest, "request must contain exactly one JSON object")
		}
		return false
	}
	return true
}

func emptyBody(w http.ResponseWriter, r *http.Request) bool {
	if r.Body == nil {
		return true
	}
	var value map[string]json.RawMessage
	d := json.NewDecoder(r.Body)
	if err := d.Decode(&value); err == io.EOF {
		return true
	} else if err != nil {
		fail(w, http.StatusBadRequest, "invalid action body")
		return false
	}
	if value == nil || len(value) != 0 {
		fail(w, http.StatusBadRequest, "action body must be an empty JSON object")
		return false
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		fail(w, http.StatusBadRequest, "action body must contain only one object")
		return false
	}
	return true
}

func (a *api) asset(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api") {
		fail(w, http.StatusNotFound, "API endpoint not found")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		fail(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if a.assets == nil {
		http.Error(w, "The embedded UI is unavailable. Build the production web assets.", http.StatusServiceUnavailable)
		return
	}
	name := strings.TrimPrefix(r.URL.Path, "/")
	if name == "" {
		name = "index.html"
	}
	if !fs.ValidPath(name) || strings.Contains(name, "\\") {
		http.NotFound(w, r)
		return
	}
	for _, part := range strings.Split(name, "/") {
		if strings.HasPrefix(part, ".") {
			http.NotFound(w, r)
			return
		}
	}
	f, err := a.assets.Open(name)
	if errors.Is(err, fs.ErrNotExist) && path.Ext(name) == "" {
		name = "index.html"
		f, err = a.assets.Open(name)
	}
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.IsDir() || info.Size() > 32<<20 {
		http.NotFound(w, r)
		return
	}
	if name == "index.html" {
		w.Header().Set("Cache-Control", "no-store")
		if a.localOnly && !a.auth.passwordRequired && !a.auth.valid(r) {
			if err = a.auth.issue(w, r, a.secureRequest(r)); err != nil {
				fail(w, http.StatusServiceUnavailable, "cannot create a local session")
				return
			}
		}
	}
	if contentType := mime.TypeByExtension(path.Ext(name)); contentType != "" {
		w.Header().Set("Content-Type", contentType)
	} else {
		w.Header().Set("Content-Type", "application/octet-stream")
	}
	if r.Method == http.MethodHead {
		return
	}
	_, _ = io.Copy(w, io.LimitReader(f, 32<<20))
}

func addEvent(state *model.State, level, message, profileID string) {
	state.Events = append(state.Events, model.Event{ID: newID(), Time: timestamp(), Level: level, Message: message, ProfileID: profileID})
}
