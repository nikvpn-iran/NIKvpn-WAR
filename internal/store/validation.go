package store

import (
	"errors"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/nikvpn-iran/nikvpn-war/internal/model"
)

func (s *Store) validate(state model.State) error {
	if state.Version != 1 {
		return errors.New("unsupported state version")
	}
	if len(state.Profiles) > MaxProfiles || len(state.Nodes) > MaxNodes || len(state.Events) > MaxEvents || len(state.Results) > MaxResults {
		return errors.New("state resource or history limit exceeded")
	}
	profiles := map[string]bool{}
	for _, p := range state.Profiles {
		if err := ValidateProfile(p); err != nil {
			return err
		}
		if profiles[p.ID] {
			return errors.New("duplicate profile ID")
		}
		profiles[p.ID] = true
		if p.BinaryPath != "" {
			if err := s.ValidateBinaryPath(p.BinaryPath); err != nil {
				return err
			}
		}
	}
	nodes := map[string]bool{}
	for _, n := range state.Nodes {
		if err := ValidateNode(n); err != nil {
			return err
		}
		if nodes[n.ID] {
			return errors.New("duplicate node ID")
		}
		nodes[n.ID] = true
	}
	if err := ValidateSettings(state.Settings); err != nil {
		return err
	}
	if state.Settings.ActiveProfileID != "" && !profiles[state.Settings.ActiveProfileID] {
		return errors.New("active profile does not exist")
	}
	events := map[string]bool{}
	for _, e := range state.Events {
		if !validID(e.ID) || !validTime(e.Time) || !text(e.Level, 32, false) || !text(e.Message, 4096, true) || (e.ProfileID != "" && !validID(e.ProfileID)) {
			return errors.New("invalid event")
		}
		if events[e.ID] {
			return errors.New("duplicate event ID")
		}
		events[e.ID] = true
	}
	results := map[string]bool{}
	for _, r := range state.Results {
		if !validID(r.ID) || !validTime(r.TestedAt) || !text(r.Kind, 32, false) || !text(r.Status, 32, false) || !text(r.Message, 4096, true) || !text(r.Vantage, 64, false) || (r.ProfileID != "" && !validID(r.ProfileID)) || r.LatencyMS < 0 || r.Bytes < 0 {
			return errors.New("invalid probe result")
		}
		if r.Status == "healthy" && (r.Vantage != "tunnel" || (r.Kind != "https" && r.Kind != "profile")) {
			return errors.New("healthy results require verified HTTPS through a tunnel")
		}
		if results[r.ID] {
			return errors.New("duplicate result ID")
		}
		results[r.ID] = true
	}
	return nil
}

func ValidateProfile(p model.Profile) error {
	if !validID(p.ID) || !text(p.Name, 160, false) || !validID(p.Engine) {
		return errors.New("profile requires a valid ID, name and engine")
	}
	if p.Role != "client" && p.Role != "server" {
		return errors.New("profile role must be client or server")
	}
	if !validHost(p.Host, true) || !validHost(p.Domain, true) {
		return errors.New("invalid profile host or domain")
	}
	if p.Port < 0 || p.Port > 65535 || p.LocalPort < 0 || p.LocalPort > 65535 {
		return errors.New("profile port is outside 0..65535")
	}
	if !validTime(p.CreatedAt) {
		return errors.New("profile creation time must be RFC3339")
	}
	if !text(p.PublicKey, 16384, true) || !text(p.Secret, 65536, true) || !text(p.URI, 1<<20, true) || !text(p.Config, 1<<20, true) || !text(p.BinaryPath, 4096, true) {
		return errors.New("profile field exceeds limits or contains invalid text")
	}
	if len(p.Resolvers) > 16 {
		return errors.New("at most 16 profile resolvers are allowed")
	}
	for _, resolver := range p.Resolvers {
		if !text(resolver, 512, false) {
			return errors.New("invalid resolver")
		}
	}
	if p.ProxyURL != "" {
		if err := ValidateProxyURL(p.ProxyURL); err != nil {
			return err
		}
	}
	if p.TargetURL != "" {
		if err := ValidateHTTPSURL(p.TargetURL); err != nil {
			return err
		}
	}
	return nil
}

func ValidateNode(n model.Node) error {
	if !validID(n.ID) || !text(n.Name, 160, false) || !validHost(n.Host, false) || n.Port < 1 || n.Port > 65535 {
		return errors.New("node requires a name, valid host and port in 1..65535")
	}
	if !text(n.User, 128, true) || !text(n.Role, 64, true) || !text(n.Notes, 16384, true) {
		return errors.New("invalid node field")
	}
	return nil
}

func ValidateSettings(settings model.Settings) error {
	if settings.Theme != "dark" && settings.Theme != "light" && settings.Theme != "system" {
		return errors.New("theme must be dark, light or system")
	}
	if settings.Language != "fa" && settings.Language != "en" {
		return errors.New("language must be fa or en")
	}
	if err := ValidateHTTPSURL(settings.ProbeURL); err != nil {
		return err
	}
	if settings.TimeoutSeconds < 1 || settings.TimeoutSeconds > 60 {
		return errors.New("probe timeout must be between 1 and 60 seconds")
	}
	if settings.Concurrency < 1 || settings.Concurrency > 8 {
		return errors.New("probe concurrency must be between 1 and 8")
	}
	if settings.ActiveProfileID != "" && !validID(settings.ActiveProfileID) {
		return errors.New("invalid active profile ID")
	}
	return nil
}

func ValidateHTTPSURL(value string) error {
	u, err := url.Parse(value)
	if err != nil || len(value) > 4096 || !text(value, 4096, false) || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Opaque != "" || u.Fragment != "" || !validHost(u.Hostname(), false) {
		return errors.New("probe URL must be an absolute HTTPS URL without user credentials or fragments")
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return errors.New("invalid HTTPS port")
		}
	}
	return nil
}

func ValidateProxyURL(value string) error {
	u, err := url.Parse(value)
	if err != nil || len(value) > 4096 || !text(value, 4096, false) || (u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "socks5" && u.Scheme != "socks5h") || !validHost(u.Hostname(), false) || u.Opaque != "" || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return errors.New("proxy URL must use http, https, socks5 or socks5h and contain only an authority")
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return errors.New("invalid proxy port")
		}
	}
	if u.User != nil {
		password, _ := u.User.Password()
		if len(u.User.Username()) > 255 || len(password) > 255 || strings.IndexFunc(u.User.Username()+password, unicode.IsControl) >= 0 {
			return errors.New("invalid proxy credentials")
		}
	}
	return nil
}

// ValidateBinaryPath rejects relative paths, traversal and symlink escapes.
// Existing binaries must be regular files below the application's engines dir.
func (s *Store) ValidateBinaryPath(path string) error {
	if path == "" || len(path) > 4096 || !filepath.IsAbs(path) || strings.HasPrefix(path, `\\`) || strings.ContainsAny(path, "\x00\r\n") {
		return errors.New("binary path must be an absolute local path in the engines directory")
	}
	root, err := filepath.Abs(s.EngineDirectory())
	if err != nil {
		return err
	}
	clean := filepath.Clean(path)
	rel, err := filepath.Rel(root, clean)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) || strings.Contains(rel, ":") {
		return errors.New("binary path is outside the approved engines directory")
	}
	rootInfo, err := os.Lstat(root)
	if err != nil || !rootInfo.IsDir() || rootInfo.Mode()&os.ModeSymlink != 0 {
		return errors.New("approved engines directory must be a real directory")
	}
	resolvedRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return errors.New("approved engines directory is unavailable")
	}
	resolved, err := filepath.EvalSymlinks(clean)
	if err != nil {
		return errors.New("binary path is unavailable")
	}
	rel, err = filepath.Rel(resolvedRoot, resolved)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return errors.New("binary symlink escapes the approved engines directory")
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.Mode().IsRegular() {
		return errors.New("binary path must identify a regular file")
	}
	return nil
}

func validID(value string) bool {
	if len(value) < 1 || len(value) > 100 {
		return false
	}
	for _, r := range value {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

func validTime(value string) bool { _, err := time.Parse(time.RFC3339Nano, value); return err == nil }

func text(value string, max int, empty bool) bool {
	if len(value) > max || !utf8.ValidString(value) || (!empty && strings.TrimSpace(value) == "") {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t' {
			return false
		}
	}
	return true
}

func validHost(host string, empty bool) bool {
	if host == "" {
		return empty
	}
	if len(host) > 253 || strings.ContainsAny(host, " /\\?#@\x00\r\n\t") {
		return false
	}
	if net.ParseIP(host) != nil {
		return true
	}
	if strings.ContainsAny(host, ":[]") {
		return false
	}
	for _, label := range strings.Split(strings.TrimSuffix(host, "."), ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}
