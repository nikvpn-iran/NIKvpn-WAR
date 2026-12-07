package server

import (
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/nikvpn-iran/nikvpn-war/internal/engine"
	"github.com/nikvpn-iran/nikvpn-war/internal/model"
	"github.com/nikvpn-iran/nikvpn-war/internal/store"
)

var errNotFound = errors.New("resource not found")

func (a *api) state(w http.ResponseWriter, r *http.Request) {
	s := a.store.Snapshot()
	runtimes := a.manager.List()
	if runtimes == nil {
		runtimes = []model.Runtime{}
	}
	engines := a.catalog()
	if engines == nil {
		engines = []model.Engine{}
	}
	writeJSON(w, http.StatusOK, struct {
		Profiles []model.Profile     `json:"profiles"`
		Nodes    []model.Node        `json:"nodes"`
		Settings model.Settings      `json:"settings"`
		Events   []model.Event       `json:"events"`
		Results  []model.ProbeResult `json:"results"`
		Runtimes []model.Runtime     `json:"runtimes"`
		Engines  []model.Engine      `json:"engines"`
		System   any                 `json:"system"`
	}{s.Profiles, s.Nodes, s.Settings, s.Events, s.Results, runtimes, engines, struct {
		Version       string `json:"version"`
		OS            string `json:"os"`
		Arch          string `json:"arch"`
		UptimeSeconds int64  `json:"uptimeSeconds"`
		LocalOnly     bool   `json:"localOnly"`
		ProxyAddress  string `json:"proxyAddress"`
	}{a.options.Version, runtime.GOOS, runtime.GOARCH, int64(time.Since(a.started).Seconds()), a.localOnly, a.options.ProxyAddress}})
}

func (a *api) profile(id string) (model.Profile, bool) {
	for _, p := range a.store.Snapshot().Profiles {
		if p.ID == id {
			return p, true
		}
	}
	return model.Profile{}, false
}

func (a *api) validateProfile(p model.Profile) error {
	if err := store.ValidateProfile(p); err != nil {
		return err
	}
	if p.BinaryPath != "" {
		if err := a.store.ValidateBinaryPath(p.BinaryPath); err != nil {
			return err
		}
	}
	return engine.Validate(p)
}

func (a *api) createProfile(w http.ResponseWriter, r *http.Request) {
	var p model.Profile
	if !decode(w, r, &p) {
		return
	}
	p.ID, p.CreatedAt = newID(), timestamp()
	p.Name = strings.TrimSpace(p.Name)
	if p.Role == "" {
		p.Role = "client"
	}
	if p.Resolvers == nil {
		p.Resolvers = []string{}
	}
	if err := a.validateProfile(p); err != nil {
		fail(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	if err := a.store.Update(func(s *model.State) error {
		s.Profiles = append(s.Profiles, p)
		addEvent(s, "info", "Profile created.", p.ID)
		return nil
	}); err != nil {
		fail(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, p)
}

func (a *api) updateProfile(w http.ResponseWriter, r *http.Request) {
	a.lifecycle.Lock()
	defer a.lifecycle.Unlock()
	id := r.PathValue("id")
	old, found := a.profile(id)
	if !found {
		fail(w, http.StatusNotFound, "profile not found")
		return
	}
	for _, run := range a.manager.List() {
		if run.ProfileID == id && (run.State == "running" || run.State == "starting" || run.State == "stopping") {
			fail(w, http.StatusConflict, "stop the managed profile before editing its configuration")
			return
		}
	}
	var p model.Profile
	if !decode(w, r, &p) {
		return
	}
	if p.ID != "" && p.ID != id {
		fail(w, http.StatusBadRequest, "profile ID cannot be changed")
		return
	}
	p.ID, p.CreatedAt = id, old.CreatedAt
	p.Name = strings.TrimSpace(p.Name)
	if p.Role == "" {
		p.Role = "client"
	}
	if p.Resolvers == nil {
		p.Resolvers = []string{}
	}
	if err := a.validateProfile(p); err != nil {
		fail(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	err := a.store.Update(func(s *model.State) error {
		for i := range s.Profiles {
			if s.Profiles[i].ID == id {
				s.Profiles[i] = p
				// Observations measured against the old definition must not make a
				// changed configuration look verified. Event history stays intact.
				results := s.Results[:0]
				for _, result := range s.Results {
					if result.ProfileID != id {
						results = append(results, result)
					}
				}
				s.Results = results
				if s.Settings.ActiveProfileID == id {
					previous, oldErr := profileProxy(old)
					current, newErr := profileProxy(p)
					if !p.Enabled || oldErr != nil || newErr != nil || previous != current {
						s.Settings.ActiveProfileID = ""
					}
				}
				addEvent(s, "info", "Profile updated.", id)
				return nil
			}
		}
		return errNotFound
	})
	if err != nil {
		resourceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (a *api) deleteProfile(w http.ResponseWriter, r *http.Request) {
	a.lifecycle.Lock()
	defer a.lifecycle.Unlock()
	if !emptyBody(w, r) {
		return
	}
	id := r.PathValue("id")
	if _, found := a.profile(id); !found {
		fail(w, http.StatusNotFound, "profile not found")
		return
	}
	for _, run := range a.manager.List() {
		if run.ProfileID == id && (run.State == "running" || run.State == "starting") {
			if _, err := a.manager.Stop(id); err != nil {
				fail(w, http.StatusConflict, "stop the running profile before deleting it")
				return
			}
		}
	}
	err := a.store.Update(func(s *model.State) error {
		for i := range s.Profiles {
			if s.Profiles[i].ID == id {
				s.Profiles = append(s.Profiles[:i], s.Profiles[i+1:]...)
				if s.Settings.ActiveProfileID == id {
					s.Settings.ActiveProfileID = ""
				}
				addEvent(s, "info", "Profile deleted.", id)
				return nil
			}
		}
		return errNotFound
	})
	if err != nil {
		resourceError(w, err)
		return
	}
	ok(w)
}

func (a *api) importProfiles(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Text string `json:"text"`
		Name string `json:"name"`
	}
	if !decode(w, r, &body) {
		return
	}
	if len(body.Text) > 3<<20 || len(body.Name) > 160 {
		fail(w, http.StatusRequestEntityTooLarge, "import exceeds size limit")
		return
	}
	imported, problems := engine.Import(body.Text, body.Name)
	if problems == nil {
		problems = []string{}
	}
	profiles := []model.Profile{}
	for _, p := range imported {
		p.ID, p.CreatedAt = newID(), timestamp()
		if p.Role == "" {
			p.Role = "client"
		}
		if p.Resolvers == nil {
			p.Resolvers = []string{}
		}
		if err := a.validateProfile(p); err != nil {
			problems = append(problems, err.Error())
			continue
		}
		profiles = append(profiles, p)
	}
	if len(profiles) > 0 {
		if err := a.store.Update(func(s *model.State) error {
			// URI imports create our own local SOCKS listeners. Allocate separate
			// ports so a subscription can be started without editing each link.
			// Native imports retain their explicitly configured listener ports.
			reserved := map[int]bool{}
			for _, existing := range s.Profiles {
				port := existing.LocalPort
				if port == 0 {
					port = 10808
				}
				reserved[port] = true
			}
			if _, port, err := net.SplitHostPort(a.options.ListenAddr); err == nil {
				n, _ := strconv.Atoi(port)
				reserved[n] = true
			}
			if u, err := url.Parse(a.options.ProxyAddress); err == nil {
				n, _ := strconv.Atoi(u.Port())
				reserved[n] = true
			}
			for i := range profiles {
				p := &profiles[i]
				if p.Engine != "xray" || p.URI == "" || p.Config != "" {
					if p.LocalPort > 0 {
						reserved[p.LocalPort] = true
					}
					continue
				}
				port := p.LocalPort
				if port < 1024 {
					port = 10808
				}
				for port <= 65535 && reserved[port] {
					port++
				}
				if port > 65535 {
					return errors.New("no unreserved local listener port available for import")
				}
				p.LocalPort = port
				reserved[port] = true
			}
			s.Profiles = append(s.Profiles, profiles...)
			addEvent(s, "info", "Profiles imported locally.", "")
			return nil
		}); err != nil {
			fail(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
	}
	writeJSON(w, http.StatusOK, struct {
		Profiles []model.Profile `json:"profiles"`
		Errors   []string        `json:"errors"`
	}{profiles, problems})
}

func (a *api) startProfile(w http.ResponseWriter, r *http.Request) {
	a.lifecycle.Lock()
	defer a.lifecycle.Unlock()
	if !emptyBody(w, r) {
		return
	}
	p, found := a.profile(r.PathValue("id"))
	if !found {
		fail(w, http.StatusNotFound, "profile not found")
		return
	}
	if err := a.validateProfile(p); err != nil {
		fail(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	run, err := a.manager.Start(p)
	if err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	if err := a.store.Update(func(s *model.State) error {
		addEvent(s, "info", "Profile start requested. Process state does not establish tunnel health.", p.ID)
		return nil
	}); err != nil {
		fail(w, http.StatusInternalServerError, "process action completed but its event could not be saved")
		return
	}
	writeJSON(w, http.StatusOK, run)
}

func (a *api) stopProfile(w http.ResponseWriter, r *http.Request) {
	a.lifecycle.Lock()
	defer a.lifecycle.Unlock()
	if !emptyBody(w, r) {
		return
	}
	id := r.PathValue("id")
	if _, found := a.profile(id); !found {
		fail(w, http.StatusNotFound, "profile not found")
		return
	}
	run, err := a.manager.Stop(id)
	if err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	if err := a.store.Update(func(s *model.State) error { addEvent(s, "info", "Profile stopped.", id); return nil }); err != nil {
		fail(w, http.StatusInternalServerError, "process action completed but its event could not be saved")
		return
	}
	writeJSON(w, http.StatusOK, run)
}

func (a *api) activateProfile(w http.ResponseWriter, r *http.Request) {
	if !emptyBody(w, r) {
		return
	}
	id := r.PathValue("id")
	p, found := a.profile(id)
	if !found {
		fail(w, http.StatusNotFound, "profile not found")
		return
	}
	if !p.Enabled {
		fail(w, http.StatusUnprocessableEntity, "enable the profile before selecting it")
		return
	}
	if _, err := profileProxy(p); err != nil {
		fail(w, http.StatusUnprocessableEntity, "profile has no supported HTTP or SOCKS5 proxy endpoint")
		return
	}
	err := a.store.Update(func(s *model.State) error {
		for _, current := range s.Profiles {
			if current.ID == id {
				if !current.Enabled {
					return errors.New("enable the profile before selecting it")
				}
				if _, err := profileProxy(current); err != nil {
					return err
				}
				s.Settings.ActiveProfileID = id
				addEvent(s, "info", "Profile selected for the application proxy. Selection does not establish tunnel health.", id)
				return nil
			}
		}
		return errNotFound
	})
	if err != nil {
		resourceError(w, err)
		return
	}
	ok(w)
}

func (a *api) profileConfig(w http.ResponseWriter, r *http.Request) {
	p, found := a.profile(r.PathValue("id"))
	if !found {
		fail(w, http.StatusNotFound, "profile not found")
		return
	}
	role := r.URL.Query().Get("role")
	if role == "" {
		role = p.Role
	}
	if role != "client" && role != "server" {
		fail(w, http.StatusBadRequest, "role must be client or server")
		return
	}
	filename, content, notes, err := engine.Generate(p, role)
	if err != nil {
		fail(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	if notes == nil {
		notes = []string{}
	}
	writeJSON(w, http.StatusOK, struct {
		Filename string   `json:"filename"`
		Content  string   `json:"content"`
		Notes    []string `json:"notes"`
	}{filename, content, notes})
}

func (a *api) createNode(w http.ResponseWriter, r *http.Request) {
	var n model.Node
	if !decode(w, r, &n) {
		return
	}
	n.ID = newID()
	n.Name = strings.TrimSpace(n.Name)
	if err := store.ValidateNode(n); err != nil {
		fail(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	if err := a.store.Update(func(s *model.State) error {
		s.Nodes = append(s.Nodes, n)
		addEvent(s, "info", "Node saved locally.", "")
		return nil
	}); err != nil {
		fail(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, n)
}

func (a *api) updateNode(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var n model.Node
	if !decode(w, r, &n) {
		return
	}
	if n.ID != "" && n.ID != id {
		fail(w, http.StatusBadRequest, "node ID cannot be changed")
		return
	}
	n.ID = id
	n.Name = strings.TrimSpace(n.Name)
	if err := store.ValidateNode(n); err != nil {
		fail(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	err := a.store.Update(func(s *model.State) error {
		for i := range s.Nodes {
			if s.Nodes[i].ID == id {
				s.Nodes[i] = n
				addEvent(s, "info", "Node updated locally.", "")
				return nil
			}
		}
		return errNotFound
	})
	if err != nil {
		resourceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, n)
}

func (a *api) deleteNode(w http.ResponseWriter, r *http.Request) {
	if !emptyBody(w, r) {
		return
	}
	id := r.PathValue("id")
	err := a.store.Update(func(s *model.State) error {
		for i := range s.Nodes {
			if s.Nodes[i].ID == id {
				s.Nodes = append(s.Nodes[:i], s.Nodes[i+1:]...)
				addEvent(s, "info", "Node deleted locally.", "")
				return nil
			}
		}
		return errNotFound
	})
	if err != nil {
		resourceError(w, err)
		return
	}
	ok(w)
}

func (a *api) updateSettings(w http.ResponseWriter, r *http.Request) {
	var settings model.Settings
	if !decode(w, r, &settings) {
		return
	}
	if err := store.ValidateSettings(settings); err != nil {
		fail(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	err := a.store.Update(func(s *model.State) error {
		if settings.ActiveProfileID != "" {
			found := false
			for _, p := range s.Profiles {
				if p.ID == settings.ActiveProfileID {
					if !p.Enabled {
						return errors.New("active profile must be enabled")
					}
					if _, err := profileProxy(p); err != nil {
						return err
					}
					found = true
					break
				}
			}
			if !found {
				return errors.New("active profile does not exist")
			}
		}
		s.Settings = settings
		addEvent(s, "info", "Settings updated.", "")
		return nil
	})
	if err != nil {
		fail(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, settings)
}

func (a *api) events(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, a.store.Snapshot().Events)
}
func (a *api) clearEvents(w http.ResponseWriter, r *http.Request) {
	if !emptyBody(w, r) {
		return
	}
	if err := a.store.Update(func(s *model.State) error { s.Events = []model.Event{}; return nil }); err != nil {
		fail(w, http.StatusInternalServerError, "events could not be cleared")
		return
	}
	ok(w)
}

func (a *api) verifyEngine(w http.ResponseWriter, r *http.Request) {
	var body struct {
		EngineID string `json:"engineId"`
		Path     string `json:"path"`
		SHA256   string `json:"sha256"`
	}
	if !decode(w, r, &body) {
		return
	}
	if err := a.store.ValidateBinaryPath(body.Path); err != nil {
		fail(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	expected, err := hex.DecodeString(body.SHA256)
	if err != nil || len(expected) != 32 {
		fail(w, http.StatusUnprocessableEntity, "sha256 must contain exactly 64 hexadecimal characters")
		return
	}
	actual, err := a.manager.VerifyBinary(body.EngineID, body.Path, strings.ToLower(body.SHA256))
	if err != nil {
		fail(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	if err := a.store.Update(func(s *model.State) error {
		addEvent(s, "info", "Local engine executable hash verified. No installer was executed.", "")
		return nil
	}); err != nil {
		fail(w, http.StatusInternalServerError, "binary was verified but its event could not be saved")
		return
	}
	writeJSON(w, http.StatusOK, struct {
		OK     bool   `json:"ok"`
		SHA256 string `json:"sha256"`
	}{true, actual})
}

func resourceError(w http.ResponseWriter, err error) {
	if errors.Is(err, errNotFound) {
		fail(w, http.StatusNotFound, "resource not found")
	} else {
		fail(w, http.StatusUnprocessableEntity, err.Error())
	}
}
