// Package deploy prepares private, offline server deployment archives. It never
// downloads a binary, opens a connection to a node, or executes an installer.
package deploy

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/nikvpn-iran/nikvpn-war/internal/engine"
	"github.com/nikvpn-iran/nikvpn-war/internal/model"
)

const (
	maxProfiles    = 128
	maxConfigBytes = 2 << 20
	maxBundleBytes = 32 << 20
)

var (
	idPattern       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	enginePattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,47}$`)
	filenamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,95}$`)
	userPattern     = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
)

// BundlePlan is safe to display: it contains opaque identifiers and static
// deployment notes, never input names, addresses, keys, or generator errors.
// Configs and generator notes in the ZIP are private and may contain secrets.
type BundlePlan struct {
	NodeID   string        `json:"nodeId"`
	Profiles []ProfilePlan `json:"profiles"`
	Skipped  int           `json:"skipped"`
	Notes    []string      `json:"notes"`
}

type ProfilePlan struct {
	ID         string   `json:"id"`
	Engine     string   `json:"engine"`
	Status     string   `json:"status"` // ready, manual, or unsupported
	ConfigPath string   `json:"configPath,omitempty"`
	Service    string   `json:"service,omitempty"`
	Binary     string   `json:"binary,omitempty"`
	Ports      []Port   `json:"ports"`
	Notes      []string `json:"notes"`
}

// Port deliberately reserves the port on every local address. This conservative
// policy avoids ambiguous IPv4/IPv6 and wildcard bind conflicts.
type Port struct {
	Protocol string `json:"protocol"`
	Number   int    `json:"number"`
}

type generateFunc func(model.Profile, string) (string, string, []string, error)

type bundleFile struct {
	name string
	data []byte
	mode fs.FileMode
}

type preparedProfile struct {
	plan  ProfilePlan
	files []bundleFile
	unit  string
	user  string
}

// Plan generates and validates the same configuration as Build, without
// creating an archive. Only profiles explicitly carrying role "server" are
// included; callers should pass their selected server profiles.
func Plan(node model.Node, profiles []model.Profile) (BundlePlan, error) {
	plan, _, err := prepare(node, profiles, engine.Generate)
	return plan, err
}

// Build returns a plaintext ZIP containing actual server configurations,
// bilingual instructions, SHA256 manifest, hardened systemd units where the
// native format is understood, and an offline, install-only script. Treat the
// entire archive as a secret. Binaries are supplied separately by the operator.
func Build(node model.Node, profiles []model.Profile) ([]byte, error) {
	return build(node, profiles, engine.Generate)
}

func build(node model.Node, profiles []model.Profile, generate generateFunc) ([]byte, error) {
	plan, prepared, err := prepare(node, profiles, generate)
	if err != nil {
		return nil, err
	}
	planJSON, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		return nil, errors.New("cannot encode deployment plan")
	}
	files := []bundleFile{
		{name: "README_EN.md", data: []byte(readmeEN), mode: 0600},
		{name: "README_FA.md", data: []byte(readmeFA), mode: 0600},
		{name: "plan.json", data: append(planJSON, '\n'), mode: 0600},
		{name: "bin/README.md", data: []byte(binaryReadme), mode: 0600},
		{name: "install.sh", data: []byte(installScript(prepared)), mode: 0700},
	}
	for _, p := range prepared {
		files = append(files, p.files...)
		if p.unit != "" {
			files = append(files, bundleFile{name: "systemd/" + p.plan.Service, data: []byte(p.unit), mode: 0600})
		}
	}
	sort.Slice(files, func(i, j int) bool { return files[i].name < files[j].name })
	var manifest strings.Builder
	total := 0
	seen := make(map[string]bool)
	for _, f := range files {
		if !safeArchivePath(f.name) || seen[f.name] {
			return nil, errors.New("unsafe or duplicate generated archive path")
		}
		seen[f.name] = true
		total += len(f.data)
		if total > maxBundleBytes {
			return nil, errors.New("deployment bundle exceeds size limit")
		}
		sum := sha256.Sum256(f.data)
		fmt.Fprintf(&manifest, "%x  %s\n", sum, f.name)
	}
	files = append(files, bundleFile{name: "MANIFEST.sha256", data: []byte(manifest.String()), mode: 0600})
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, f := range files {
		h := &zip.FileHeader{Name: f.name, Method: zip.Deflate}
		h.SetMode(f.mode)
		// Reproducible archives do not disclose profile timestamps.
		h.SetModTime(time.Date(1980, time.January, 1, 0, 0, 0, 0, time.UTC))
		entry, err := w.CreateHeader(h)
		if err != nil {
			return nil, errors.New("cannot create deployment archive")
		}
		if _, err := entry.Write(f.data); err != nil {
			return nil, errors.New("cannot write deployment archive")
		}
	}
	if err := w.Close(); err != nil {
		return nil, errors.New("cannot finish deployment archive")
	}
	return buf.Bytes(), nil
}

func prepare(node model.Node, profiles []model.Profile, generate generateFunc) (BundlePlan, []preparedProfile, error) {
	plan := BundlePlan{Profiles: []ProfilePlan{}, Notes: []string{
		"Private plaintext bundle: server configs and generator notes may contain credentials.",
		"Offline preparation only; no binaries are fetched and no node is contacted.",
		"Installation leaves every generated service stopped and disabled; review before starting manually.",
		"Ready means an installable service recipe, never a tested or healthy tunnel.",
	}}
	if !idPattern.MatchString(node.ID) {
		return plan, nil, errors.New("node ID must contain only 1-64 ASCII letters, digits, hyphens or underscores, beginning with a letter or digit")
	}
	if len(node.Name) > 4096 || len(node.Notes) > 8192 || (node.Host != "" && !validHost(node.Host)) || !optionalPort(node.Port) || (node.User != "" && !userPattern.MatchString(node.User)) {
		return plan, nil, errors.New("invalid node metadata, host, port or username")
	}
	plan.NodeID = opaqueID("n-", node.ID)
	if len(profiles) > maxProfiles {
		return plan, nil, errors.New("too many profiles for one deployment bundle")
	}
	seen := make(map[string]bool)
	ports := make(map[Port]string)
	prepared := make([]preparedProfile, 0, len(profiles))
	total := 0
	for _, original := range profiles {
		if !strings.EqualFold(strings.TrimSpace(original.Role), "server") {
			plan.Skipped++
			continue
		}
		p := original
		p.Role = "server"
		if !idPattern.MatchString(p.ID) || !enginePattern.MatchString(p.Engine) {
			return plan, nil, errors.New("server profile has an invalid ID or engine identifier")
		}
		id := opaqueID("p-", p.ID)
		if seen[id] {
			return plan, nil, errors.New("duplicate server profile ID")
		}
		seen[id] = true
		if !optionalPort(p.Port) || !optionalPort(p.LocalPort) || (p.Host != "" && !validHost(p.Host)) || (p.Domain != "" && !validDomain(p.Domain)) {
			return plan, nil, errors.New("server profile contains an invalid host, domain or port")
		}
		if len(p.Config) > maxConfigBytes || len(p.Secret) > maxConfigBytes || len(p.URI) > maxConfigBytes || len(p.Name) > 4096 {
			return plan, nil, errors.New("server profile exceeds size limit")
		}
		filename, content, generatorNotes, genErr := generate(p, "server")
		pp := preparedProfile{plan: ProfilePlan{ID: id, Engine: p.Engine, Status: "unsupported", Ports: []Port{}, Notes: []string{}}}
		if genErr != nil || strings.TrimSpace(content) == "" {
			pp.plan.Notes = append(pp.plan.Notes, "The engine did not produce a usable server configuration. No startup command or service is generated. Review the engine catalog and upstream documentation.")
		} else {
			// Never use a generator's filename directly: even a seemingly safe
			// name could contain a profile name or a key.
			if !filenamePattern.MatchString(filename) || strings.Contains(filename, "..") {
				return plan, nil, errors.New("engine returned an unsafe config filename")
			}
			if len(content) > maxConfigBytes {
				return plan, nil, errors.New("generated server config exceeds size limit")
			}
			ext := strings.ToLower(path.Ext(filename))
			switch ext {
			case ".json", ".toml", ".yaml", ".yml", ".conf", ".ini", ".txt":
			default:
				ext = ".txt"
			}
			pp.plan.ConfigPath = "profiles/" + id + "/server" + ext
			pp.plan.Status = "manual"
			pp.files = append(pp.files, bundleFile{name: pp.plan.ConfigPath, data: []byte(content), mode: 0600})
			if len(generatorNotes) != 0 {
				encoded, err := json.MarshalIndent(generatorNotes, "", "  ")
				if err != nil || len(encoded) > maxConfigBytes {
					return plan, nil, errors.New("engine generator notes exceed size limit")
				}
				pp.files = append(pp.files, bundleFile{name: "profiles/" + id + "/generator-notes.json", data: encoded, mode: 0600})
			}
			configureService(p, content, &pp)
		}
		for _, port := range pp.plan.Ports {
			if previous, exists := ports[port]; exists && previous != id {
				return plan, nil, errors.New("server profiles have overlapping listener ports; this bundle conservatively reserves each port on all addresses")
			}
			ports[port] = id
		}
		for _, f := range pp.files {
			total += len(f.data)
		}
		if total > maxBundleBytes {
			return plan, nil, errors.New("deployment bundle exceeds size limit")
		}
		prepared = append(prepared, pp)
	}
	if len(prepared) == 0 {
		return plan, nil, errors.New("select at least one profile with role server")
	}
	sort.Slice(prepared, func(i, j int) bool { return prepared[i].plan.ID < prepared[j].plan.ID })
	for _, pp := range prepared {
		plan.Profiles = append(plan.Profiles, pp.plan)
	}
	return plan, prepared, nil
}

func opaqueID(prefix, id string) string {
	sum := sha256.Sum256([]byte(id))
	return prefix + hex.EncodeToString(sum[:12])
}

func optionalPort(port int) bool { return port >= 0 && port <= 65535 }

func safeArchivePath(name string) bool {
	return name != "" && !strings.ContainsAny(name, "\\\r\n\x00") && !strings.HasPrefix(name, "/") && path.Clean(name) == name && !strings.HasPrefix(name, "../") && name != ".."
}
