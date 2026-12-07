package server

import (
	"net/http"

	"github.com/nikvpn-iran/nikvpn-war/internal/cloud"
	"github.com/nikvpn-iran/nikvpn-war/internal/deploy"
	"github.com/nikvpn-iran/nikvpn-war/internal/model"
	"github.com/nikvpn-iran/nikvpn-war/internal/panelbridge"
)

func (a *api) beginExport(w http.ResponseWriter) bool {
	select {
	case a.exportSlots <- struct{}{}:
		return true
	default:
		w.Header().Set("Retry-After", "5")
		fail(w, http.StatusTooManyRequests, "too many concurrent export or panel inspection requests")
		return false
	}
}

func privateZIP(w http.ResponseWriter, filename string, data []byte) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	_, _ = w.Write(data)
}

func (a *api) nodeBundle(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ProfileIDs []string `json:"profileIds"`
	}
	if !decode(w, r, &body) {
		return
	}
	if len(body.ProfileIDs) > 512 {
		fail(w, http.StatusUnprocessableEntity, "too many selected profiles")
		return
	}
	snapshot := a.store.Snapshot()
	var node model.Node
	found := false
	for _, candidate := range snapshot.Nodes {
		if candidate.ID == r.PathValue("id") {
			node, found = candidate, true
			break
		}
	}
	if !found {
		fail(w, http.StatusNotFound, "node not found")
		return
	}
	selected := make(map[string]bool, len(body.ProfileIDs))
	for _, id := range body.ProfileIDs {
		if id == "" || len(id) > 128 {
			fail(w, http.StatusUnprocessableEntity, "invalid selected profile ID")
			return
		}
		selected[id] = true
	}
	profiles := []model.Profile{}
	for _, p := range snapshot.Profiles {
		if len(body.ProfileIDs) != 0 && !selected[p.ID] {
			continue
		}
		if p.Role != "server" {
			if selected[p.ID] {
				fail(w, http.StatusUnprocessableEntity, "deployment requires server-role profiles")
				return
			}
			continue
		}
		profiles = append(profiles, p)
		delete(selected, p.ID)
	}
	if len(selected) != 0 {
		fail(w, http.StatusNotFound, "selected server profile not found")
		return
	}
	if len(profiles) == 0 {
		fail(w, http.StatusUnprocessableEntity, "create or select at least one server-role profile")
		return
	}
	if !a.beginExport(w) {
		return
	}
	defer func() { <-a.exportSlots }()
	data, err := deploy.Build(node, profiles)
	if err != nil {
		fail(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	privateZIP(w, "nikvpn-war-PRIVATE-server.zip", data)
}

func (a *api) cloudProviders(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, cloud.Providers())
}

func (a *api) cloudExport(w http.ResponseWriter, r *http.Request) {
	var body cloud.Request
	if !decode(w, r, &body) {
		return
	}
	if !a.beginExport(w) {
		return
	}
	defer func() { <-a.exportSlots }()
	data, err := cloud.Build(body)
	if err != nil {
		fail(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	privateZIP(w, "nikvpn-war-PRIVATE-cloud-relay.zip", data)
}

func (a *api) inspectPanel(w http.ResponseWriter, r *http.Request) {
	var body panelbridge.Request
	if !decode(w, r, &body) {
		return
	}
	if !a.beginExport(w) {
		return
	}
	defer func() { <-a.exportSlots }()
	report, err := panelbridge.Inspect(r.Context(), body)
	if err != nil {
		fail(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, report)
}
