package server

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/nikvpn-iran/nikvpn-war/internal/engine"
	"github.com/nikvpn-iran/nikvpn-war/internal/model"
	"github.com/nikvpn-iran/nikvpn-war/internal/probe"
	"github.com/nikvpn-iran/nikvpn-war/internal/store"
)

// A forwarded TCP port is deliberately excluded. dnstt, Backhaul, rathole and
// SNI forwarders need an explicit proxyUrl pointing at a real upstream proxy.
func profileProxy(p model.Profile) (string, error) {
	if p.Role != "client" {
		return "", errors.New("a server profile cannot be an application proxy")
	}
	return engine.ProfileProxyURL(p)
}

func profileRequest(p model.Profile, settings model.Settings) probe.Request {
	target := p.TargetURL
	if target == "" {
		target = settings.ProbeURL
	}
	proxyURL, err := profileProxy(p)
	if err == nil {
		return probe.Request{Kind: "profile", ProfileID: p.ID, URL: target, ProxyURL: proxyURL, Timeout: time.Duration(settings.TimeoutSeconds) * time.Second}
	}
	if p.Host != "" && p.Port > 0 {
		return probe.Request{Kind: "tcp", ProfileID: p.ID, Host: p.Host, Port: p.Port, Timeout: time.Duration(settings.TimeoutSeconds) * time.Second}
	}
	// probe.Run records a failed unsupported profile check without inventing a
	// measurement or falling back to the machine's direct internet connection.
	return probe.Request{Kind: "profile", ProfileID: p.ID, URL: target, Timeout: time.Duration(settings.TimeoutSeconds) * time.Second}
}

func (a *api) measured(ctx context.Context, req probe.Request) (model.ProbeResult, error) {
	select {
	case a.probeSlots <- struct{}{}:
		defer func() { <-a.probeSlots }()
	case <-ctx.Done():
		return model.ProbeResult{}, ctx.Err()
	}
	result := probe.Run(ctx, req)
	if result.ID == "" {
		result.ID = newID()
	}
	if result.TestedAt == "" {
		result.TestedAt = timestamp()
	}
	if result.Vantage == "" {
		result.Vantage = "direct"
	}
	if result.Status == "healthy" && (req.ProxyURL == "" || result.Vantage != "tunnel" || (req.Kind != "https" && req.Kind != "profile")) {
		result.Status = "reachable"
		result.Message = "Endpoint reachable; verified HTTPS through a profile proxy was not established."
	}
	return result, nil
}

func (a *api) saveResult(result model.ProbeResult) error {
	return a.store.Update(func(s *model.State) error {
		s.Results = append(s.Results, result)
		addEvent(s, "info", "Network probe completed. Inspect the result for its measured scope and vantage.", result.ProfileID)
		return nil
	})
}

var errObservationStale = errors.New("profile changed during the probe; run it again against the current configuration")

func (a *api) saveProfileResult(result model.ProbeResult, measuredProfile model.Profile) error {
	return a.store.Update(func(s *model.State) error {
		for _, current := range s.Profiles {
			if current.ID == measuredProfile.ID && reflect.DeepEqual(current, measuredProfile) {
				s.Results = append(s.Results, result)
				addEvent(s, "info", "Profile probe completed. Inspect measured scope and vantage.", result.ProfileID)
				return nil
			}
		}
		return errObservationStale
	})
}

func (a *api) probeProfile(w http.ResponseWriter, r *http.Request) {
	if !emptyBody(w, r) {
		return
	}
	p, found := a.profile(r.PathValue("id"))
	if !found {
		fail(w, http.StatusNotFound, "profile not found")
		return
	}
	settings := a.store.Snapshot().Settings
	ctx, cancel := context.WithTimeout(r.Context(), time.Duration(settings.TimeoutSeconds+1)*time.Second)
	defer cancel()
	result, err := a.measured(ctx, profileRequest(p, settings))
	if err != nil {
		fail(w, http.StatusRequestTimeout, "probe request was canceled before it could run")
		return
	}
	if err := a.saveProfileResult(result, p); err != nil {
		if errors.Is(err, errObservationStale) {
			fail(w, http.StatusConflict, err.Error())
			return
		}
		fail(w, http.StatusInternalServerError, "probe completed but its result could not be saved")
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (a *api) runProbe(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Kind      string `json:"kind"`
		ProfileID string `json:"profileId"`
		Host      string `json:"host"`
		Port      int    `json:"port"`
		Resolver  string `json:"resolver"`
		Domain    string `json:"domain"`
		URL       string `json:"url"`
		ProxyURL  string `json:"proxyUrl"`
	}
	if !decode(w, r, &body) {
		return
	}
	settings := a.store.Snapshot().Settings
	req := probe.Request{Kind: body.Kind, ProfileID: body.ProfileID, Host: body.Host, Port: body.Port, Resolver: body.Resolver, Domain: body.Domain, URL: body.URL, ProxyURL: body.ProxyURL, Timeout: time.Duration(settings.TimeoutSeconds) * time.Second}
	var measuredProfile *model.Profile
	switch body.Kind {
	case "profile":
		p, found := a.profile(body.ProfileID)
		if !found {
			fail(w, http.StatusNotFound, "profile not found")
			return
		}
		req = profileRequest(p, settings)
		measuredProfile = &p
	case "https":
		if req.URL == "" {
			req.URL = settings.ProbeURL
		}
		if err := store.ValidateHTTPSURL(req.URL); err != nil {
			fail(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		if req.ProxyURL != "" {
			if err := store.ValidateProxyURL(req.ProxyURL); err != nil {
				fail(w, http.StatusUnprocessableEntity, err.Error())
				return
			}
		}
	case "tcp":
		if len(body.Host) > 253 || strings.ContainsAny(body.Host, " /\\@?#\x00\r\n\t") || body.Host == "" || body.Port < 1 || body.Port > 65535 {
			fail(w, http.StatusUnprocessableEntity, "TCP probe requires a valid host and port in 1..65535")
			return
		}
		if body.ProxyURL != "" {
			fail(w, http.StatusUnprocessableEntity, "TCP reachability probes do not establish proxy health; use HTTPS")
			return
		}
	case "dns":
		if len(body.Resolver) > 512 || len(body.Domain) > 253 || strings.ContainsAny(body.Resolver+body.Domain, "\x00\r\n\t ") || body.Domain == "" {
			fail(w, http.StatusUnprocessableEntity, "DNS probe requires a valid domain and optional resolver")
			return
		}
		if body.ProxyURL != "" {
			fail(w, http.StatusUnprocessableEntity, "DNS reachability probes do not establish proxy health; use HTTPS")
			return
		}
	default:
		fail(w, http.StatusUnprocessableEntity, "probe kind must be profile, tcp, dns or https")
		return
	}
	if body.Kind != "profile" && body.ProfileID != "" {
		fail(w, http.StatusUnprocessableEntity, "profileId is only accepted for a profile probe")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Duration(settings.TimeoutSeconds+1)*time.Second)
	defer cancel()
	result, err := a.measured(ctx, req)
	if err != nil {
		fail(w, http.StatusRequestTimeout, "probe request was canceled before it could run")
		return
	}
	if err := func() error {
		if measuredProfile != nil {
			return a.saveProfileResult(result, *measuredProfile)
		}
		return a.saveResult(result)
	}(); err != nil {
		if errors.Is(err, errObservationStale) {
			fail(w, http.StatusConflict, err.Error())
			return
		}
		fail(w, http.StatusInternalServerError, "probe completed but its result could not be saved")
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (a *api) emergency(w http.ResponseWriter, r *http.Request) {
	if !emptyBody(w, r) {
		return
	}
	snapshot := a.store.Snapshot()
	profiles := []model.Profile{}
	for _, p := range snapshot.Profiles {
		if p.Enabled {
			profiles = append(profiles, p)
			if len(profiles) == 16 {
				break
			}
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	type observation struct {
		index    int
		result   model.ProbeResult
		proxyURL string
	}
	jobs := make(chan int, len(profiles))
	observations := make(chan observation, len(profiles))
	for i := range profiles {
		jobs <- i
	}
	close(jobs)
	workers := snapshot.Settings.Concurrency
	if workers > 4 {
		workers = 4
	}
	if workers > len(profiles) {
		workers = len(profiles)
	}
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for index := range jobs {
				if ctx.Err() != nil {
					return
				}
				req := profileRequest(profiles[index], snapshot.Settings)
				result, err := a.measured(ctx, req)
				if err != nil {
					return
				}
				observations <- observation{index, result, req.ProxyURL}
			}
		}()
	}
	wg.Wait()
	close(observations)
	ordered := make([]*observation, len(profiles))
	for o := range observations {
		copy := o
		ordered[o.index] = &copy
	}
	results := []model.ProbeResult{}
	var best *observation
	for _, o := range ordered {
		if o == nil {
			continue
		}
		results = append(results, o.result)
		if o.proxyURL != "" && o.result.Status == "healthy" && o.result.Vantage == "tunnel" && (o.result.Kind == "https" || o.result.Kind == "profile") {
			if best == nil || o.result.LatencyMS < best.result.LatencyMS {
				best = o
			}
		}
	}
	selected := ""
	err := a.store.Update(func(s *model.State) error {
		for _, observation := range ordered {
			if observation == nil {
				continue
			}
			for _, current := range s.Profiles {
				if current.ID == observation.result.ProfileID && reflect.DeepEqual(current, profiles[observation.index]) {
					s.Results = append(s.Results, observation.result)
					break
				}
			}
		}
		// Honor the current setting, including changes made while the probes ran.
		if s.Settings.AutoFailover && best != nil {
			for _, current := range s.Profiles {
				if current.ID == best.result.ProfileID && current.Enabled {
					proxyURL, err := profileProxy(current)
					// A concurrently edited endpoint has not been tested.
					if err == nil && proxyURL == best.proxyURL && reflect.DeepEqual(current, profiles[best.index]) {
						s.Settings.ActiveProfileID = current.ID
						selected = current.ID
					}
					break
				}
			}
		}
		message := "Emergency probes completed; no profile was automatically selected."
		if selected != "" {
			message = "Emergency probes selected a profile after verified HTTPS through its proxy."
		}
		addEvent(s, "info", message, selected)
		return nil
	})
	if err != nil {
		fail(w, http.StatusInternalServerError, "emergency probe results could not be saved")
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Results           []model.ProbeResult `json:"results"`
		SelectedProfileID string              `json:"selectedProfileId"`
	}{results, selected})
}
