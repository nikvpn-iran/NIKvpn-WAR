package engine

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/nikvpn-iran/nikvpn-war/internal/model"
)

const maxBinarySize = 512 << 20

type binaryRecord struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

type instance struct {
	view      model.Runtime
	cmd       *exec.Cmd
	child     *childProcess
	done      chan struct{}
	stopping  bool
	ports     []string
	logs      *redactingLog
	directory string
}

type Manager struct {
	mu        sync.Mutex
	dataDir   string
	engineDir string
	runDir    string
	initErr   error
	closed    bool
	verified  map[string]binaryRecord
	active    map[string]*instance
	wait      sync.WaitGroup
}

func NewManager(dataDir string) *Manager {
	m := &Manager{verified: map[string]binaryRecord{}, active: map[string]*instance{}}
	m.dataDir, m.initErr = filepath.Abs(dataDir)
	if m.initErr != nil {
		return m
	}
	m.engineDir, m.runDir = filepath.Join(m.dataDir, "engines"), filepath.Join(m.dataDir, "runtime")
	for _, directory := range []string{m.engineDir, m.runDir} {
		if m.initErr = privateDir(directory); m.initErr != nil {
			return m
		}
	}
	path := filepath.Join(m.engineDir, "verified.json")
	if err := noSymlinks(path, true); err != nil {
		m.initErr = err
		return m
	}
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return m
	}
	if err != nil {
		m.initErr = errors.New("cannot read verified engine registry")
		return m
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 65537))
	if err != nil || len(data) > 65536 || json.Unmarshal(data, &m.verified) != nil || m.verified == nil {
		m.initErr = errors.New("verified engine registry is invalid or exceeds its size limit")
		m.verified = map[string]binaryRecord{}
	}
	for id, record := range m.verified {
		entry, exists := findEngine(id)
		if !exists || entry.Support != "managed" || canonical(id) != id || !validDigest(record.SHA256) || !filepath.IsAbs(record.Path) {
			m.initErr = errors.New("verified engine registry contains an invalid record")
			m.verified = map[string]binaryRecord{}
			break
		}
	}
	return m
}

func (m *Manager) Catalog() []model.Engine {
	m.mu.Lock()
	defer m.mu.Unlock()
	catalog := Catalog()
	for i := range catalog {
		if record, exists := m.verified[catalog[i].ID]; exists {
			if _, err := executableFile(record.Path); err == nil {
				catalog[i].Installed, catalog[i].BinaryPath = true, record.Path
			}
		}
	}
	return catalog
}

func (m *Manager) List() []model.Runtime {
	m.mu.Lock()
	defer m.mu.Unlock()
	list := make([]model.Runtime, 0, len(m.active))
	for _, process := range m.active {
		list = append(list, process.view)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ProfileID < list[j].ProfileID })
	return list
}

// VerifyBinary registers an existing explicit local executable only after an
// exact user-supplied SHA256 match. It performs no download or execution.
// Server policy must authorize any explicit path outside its approved directory.
func (m *Manager) VerifyBinary(engineID, path, expected string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return "", errors.New("engine manager is closed")
	}
	if m.initErr != nil {
		return "", m.initErr
	}
	engineID = canonical(engineID)
	entry, exists := findEngine(engineID)
	if !exists || entry.Support != "managed" {
		return "", errors.New("this engine has no managed local executable adapter")
	}
	if !validDigest(expected) {
		return "", errors.New("sha256 must be exactly 64 hexadecimal characters")
	}
	path, err := executableFile(path)
	if err != nil {
		return "", err
	}
	actual, err := hashFile(path)
	if err != nil {
		return "", err
	}
	if !equalDigest(actual, expected) {
		return "", errors.New("local executable SHA256 does not match the supplied digest")
	}
	old, hadOld := m.verified[engineID]
	m.verified[engineID] = binaryRecord{Path: path, SHA256: actual}
	if err = m.saveRegistry(); err != nil {
		if hadOld {
			m.verified[engineID] = old
		} else {
			delete(m.verified, engineID)
		}
		return "", err
	}
	return actual, nil
}

// Start launches a client only. A successful result means a real process was
// created, and explicitly does not mean a connection or tunnel is healthy.
func (m *Manager) Start(p model.Profile) (model.Runtime, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	failed := model.Runtime{ProfileID: p.ID, State: "failed"}
	fail := func(message string) (model.Runtime, error) {
		failed.Message = message
		return failed, errors.New(message)
	}
	if m.closed {
		return fail("engine manager is closed")
	}
	if m.initErr != nil {
		return fail(m.initErr.Error())
	}
	if p.ID == "" {
		return fail("a persisted profile ID is required")
	}
	if err := Validate(p); err != nil {
		return fail(err.Error())
	}
	if p.Role == "server" {
		return fail("managed execution is restricted to clients; server files can be generated for external deployment")
	}
	if current := m.active[p.ID]; current != nil && current.cmd != nil {
		return current.view, errors.New("profile process is already running or stopping")
	}
	engineID := canonical(p.Engine)
	entry, exists := findEngine(engineID)
	if !exists || entry.Support != "managed" {
		return fail("this engine is generated/external only; no process was launched")
	}
	if engineID == "sni-spoofing-go" && runtime.GOOS != "windows" {
		return fail("managed SNI-Spoofing-Go is Windows-only; the Linux upstream changes iptables rules")
	}
	supported := false
	for _, platform := range entry.Platforms {
		supported = supported || platform == runtime.GOOS
	}
	if !supported {
		return fail("this managed adapter does not support the current OS")
	}
	record, ok := m.verified[engineID]
	if !ok {
		return fail("register the existing local engine binary with its exact SHA256 before starting")
	}
	if p.BinaryPath != "" && filepath.Clean(p.BinaryPath) != record.Path {
		return fail("profile binaryPath does not match the verified executable registered for this engine")
	}
	filename, content, _, err := Generate(p, "client")
	if err != nil {
		return fail(err.Error())
	}
	ports, err := intendedPorts(engineID, p, content)
	if err != nil {
		return fail(err.Error())
	}
	for _, candidate := range ports {
		for _, running := range m.active {
			if running.cmd == nil {
				continue
			}
			for _, occupied := range running.ports {
				if candidate == occupied {
					return fail("local listener port is already reserved by another managed profile")
				}
			}
		}
		listener, err := net.Listen("tcp", candidate)
		if err != nil {
			return fail("local listener port is already in use or unavailable")
		}
		listener.Close()
		if engineID == "masterdns" {
			packet, err := net.ListenPacket("udp", candidate)
			if err != nil {
				return fail("local SOCKS UDP port is already in use or unavailable")
			}
			packet.Close()
		}
	}
	// Hash the ID; it never becomes an uncontrolled directory component.
	digest := sha256.Sum256([]byte(p.ID))
	directory, err := os.MkdirTemp(m.runDir, hex.EncodeToString(digest[:8])+"-")
	if err != nil {
		return fail("cannot create the private profile working directory")
	}
	started := false
	defer func() {
		if !started {
			os.RemoveAll(directory) // This exact directory was created above by this call.
		}
	}()
	if err = os.Chmod(directory, 0700); err != nil {
		return fail("cannot restrict profile directory permissions")
	}
	// Execute a private verified snapshot, closing the hash-to-launch race with
	// a replaceable external binary path. Source paths are never PATH-searched.
	binaryName := "engine"
	if runtime.GOOS == "windows" {
		binaryName += ".exe"
	}
	binaryPath := filepath.Join(directory, binaryName)
	if err = copyVerified(record, binaryPath); err != nil {
		return fail(err.Error())
	}
	if err = os.WriteFile(filepath.Join(directory, filename), []byte(content), 0600); err != nil {
		return fail("cannot write private native client configuration")
	}
	args := []string{}
	switch engineID {
	case "xray", "local":
		args = []string{"run", "-config", filename}
	case "masterdns":
		resolvers, _ := masterResolvers(p)
		if err = os.WriteFile(filepath.Join(directory, "client_resolvers.txt"), []byte(resolvers), 0600); err != nil {
			return fail("cannot write private resolver file")
		}
		args = []string{"-config", filename, "-resolvers", "client_resolvers.txt"}
	case "dnstt":
		args, err = dnsttArgs(p, "client")
	case "gooserelay":
		args = []string{"-config", filename}
	case "sni-spoofing-go":
		for _, dependency := range []string{"WinDivert.dll", "WinDivert64.sys"} {
			if err = copyDependency(filepath.Join(filepath.Dir(record.Path), dependency), filepath.Join(directory, dependency)); err != nil {
				return fail("SNI spoofing needs regular local WinDivert.dll and WinDivert64.sys files next to its registered executable; provision them separately")
			}
		}
	case "backhaul":
		args = []string{"-c", filename}
	case "rathole":
		args = []string{"--client", filename}
	default:
		return fail("managed adapter has no safe fixed argument schema")
	}
	if err != nil {
		return fail(err.Error())
	}
	logs := newRedactingLog(p, content)
	cmd := exec.Command(binaryPath, args...)
	cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = directory, childEnvironment(), logs, logs
	// A child that inherits an output pipe must not block Wait forever after
	// its parent exits. Reap then closes the job/process group to remove it.
	cmd.WaitDelay = 2 * time.Second
	child, err := startChild(cmd)
	if err != nil {
		return fail("engine process could not be started; check executable OS/architecture, permissions and native dependencies")
	}
	process := &instance{view: model.Runtime{ProfileID: p.ID, State: "running", PID: cmd.Process.Pid,
		StartedAt: time.Now().UTC().Format(time.RFC3339Nano), Message: "process running; tunnel egress is untested"},
		cmd: cmd, child: child, done: make(chan struct{}), ports: ports, logs: logs, directory: directory}
	m.active[p.ID] = process
	started = true
	m.wait.Add(1)
	go m.reap(process)
	return process.view, nil
}

func (m *Manager) reap(process *instance) {
	defer m.wait.Done()
	err := process.cmd.Wait()
	process.child.Close() // Also terminates children left behind by a parent exit.
	process.logs.finish()
	os.RemoveAll(process.directory) // Only this instance's private directory.
	m.mu.Lock()
	process.view.PID = 0
	if process.stopping {
		process.view.State, process.view.Message = "stopped", "process and managed children stopped"
	} else if err != nil {
		process.view.State = "failed"
		process.view.Message = fmt.Sprintf("engine exited with code %d; tunnel health was not inferred", process.cmd.ProcessState.ExitCode())
	} else {
		process.view.State, process.view.Message = "exited", "engine exited normally; tunnel health was not inferred"
	}
	process.cmd = nil
	close(process.done)
	m.mu.Unlock()
}

func (m *Manager) Stop(id string) (model.Runtime, error) {
	m.mu.Lock()
	process := m.active[id]
	if process == nil {
		m.mu.Unlock()
		return model.Runtime{ProfileID: id, State: "stopped", Message: "no managed process exists"}, nil
	}
	if process.cmd == nil {
		view := process.view
		m.mu.Unlock()
		return view, nil
	}
	process.stopping = true
	process.view.State, process.view.Message = "stopping", "stopping process and managed children"
	child, done := process.child, process.done
	m.mu.Unlock()
	child.Kill()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case <-done:
		m.mu.Lock()
		view := process.view
		m.mu.Unlock()
		return view, nil
	case <-timer.C:
		m.mu.Lock()
		view := process.view
		m.mu.Unlock()
		return view, errors.New("engine termination is still pending")
	}
}

func (m *Manager) Close() {
	m.mu.Lock()
	m.closed = true
	children := []*childProcess{}
	for _, process := range m.active {
		if process.cmd != nil {
			process.stopping = true
			children = append(children, process.child)
		}
	}
	m.mu.Unlock()
	for _, child := range children {
		child.Kill()
	}
	m.wait.Wait()
}

// Logs returns a bounded, scrubbed in-memory tail. Raw child output is never
// persisted or included in runtime errors. Returned strings are independent.
func (m *Manager) Logs(id string) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if process := m.active[id]; process != nil {
		return process.logs.snapshot()
	}
	return []string{}
}

func intendedPorts(id string, p model.Profile, config string) ([]string, error) {
	switch id {
	case "xray", "local":
		cfg, err := nativeXray(config)
		if err != nil {
			return nil, err
		}
		ports := []string{}
		for _, value := range cfg["inbounds"].([]any) {
			inbound := value.(map[string]any)
			port, _ := number(inbound["port"])
			host, _ := inbound["listen"].(string)
			ports = append(ports, endpoint(host, port))
		}
		return ports, nil
	case "masterdns", "dnstt", "sni-spoofing-go":
		return []string{endpoint("127.0.0.1", localPort(p))}, nil
	case "gooserelay":
		cfg, err := gooseConfig(p, "client")
		if err != nil {
			return nil, err
		}
		port, _ := number(cfg["socks_port"])
		return []string{endpoint("127.0.0.1", port)}, nil
	}
	return []string{}, nil // Reverse clients use existing service targets.
}

func childEnvironment() []string {
	allowed := map[string]bool{"PATH": true, "SYSTEMROOT": true, "WINDIR": true, "TEMP": true, "TMP": true, "TMPDIR": true, "HOME": true, "USERPROFILE": true, "APPDATA": true, "LOCALAPPDATA": true, "LANG": true, "SSL_CERT_FILE": true, "SSL_CERT_DIR": true}
	environment := []string{}
	for _, item := range os.Environ() {
		key, _, _ := strings.Cut(item, "=")
		if allowed[strings.ToUpper(key)] {
			environment = append(environment, item)
		}
	}
	return environment
}

func executableFile(path string) (string, error) {
	if !filepath.IsAbs(path) || len(path) > 4096 || hasControl(path) || strings.HasPrefix(path, `\\`) {
		return "", errors.New("executable must be an explicit absolute local regular file; PATH names, commands and network paths are refused")
	}
	path = filepath.Clean(path)
	if err := noSymlinks(path, false); err != nil {
		return "", err
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxBinarySize {
		return "", errors.New("executable must be an existing regular file between 1 byte and 512 MiB")
	}
	if runtime.GOOS == "windows" {
		if !strings.EqualFold(filepath.Ext(path), ".exe") {
			return "", errors.New("Windows engines must be native .exe files; batch scripts and shell commands are refused")
		}
	} else if info.Mode()&0111 == 0 {
		return "", errors.New("local engine file is not executable")
	}
	file, err := os.Open(path)
	if err != nil {
		return "", errors.New("cannot inspect native executable header")
	}
	header := make([]byte, 4)
	_, err = io.ReadFull(file, header)
	file.Close()
	if err != nil {
		return "", errors.New("native executable header is too short")
	}
	native := string(header) == "\x7fELF"
	if runtime.GOOS == "windows" {
		native = string(header[:2]) == "MZ"
	} else if runtime.GOOS == "darwin" {
		native = string(header) == "\xfe\xed\xfa\xce" || string(header) == "\xce\xfa\xed\xfe" || string(header) == "\xfe\xed\xfa\xcf" || string(header) == "\xcf\xfa\xed\xfe" || string(header) == "\xca\xfe\xba\xbe"
	}
	if !native {
		return "", errors.New("engine must be a native executable for this OS; interpreter scripts are refused")
	}
	return path, nil
}

func noSymlinks(path string, missingOK bool) error {
	current := filepath.Clean(path)
	for {
		info, err := os.Lstat(current)
		if err != nil && !(missingOK && errors.Is(err, os.ErrNotExist)) {
			return errors.New("local path cannot be inspected")
		}
		if err == nil && info.Mode()&os.ModeSymlink != 0 {
			return errors.New("symlink/reparse paths are not permitted for engine files or working directories")
		}
		parent := filepath.Dir(current)
		if parent == current {
			return nil
		}
		current = parent
	}
}

func privateDir(path string) error {
	if err := noSymlinks(path, true); err != nil {
		return err
	}
	if err := os.MkdirAll(path, 0700); err != nil {
		return errors.New("cannot create private engine directory")
	}
	if err := os.Chmod(path, 0700); err != nil {
		return errors.New("cannot restrict engine directory permissions")
	}
	return nil
}

func hashFile(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", errors.New("cannot open local executable")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return "", errors.New("local executable is not a regular file")
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(file, maxBinarySize+1))
	if err != nil || n > maxBinarySize {
		return "", errors.New("cannot hash executable within the size limit")
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func validDigest(value string) bool { return len(value) == 64 && isHex(value) }
func equalDigest(actual, expected string) bool {
	return subtle.ConstantTimeCompare([]byte(strings.ToLower(actual)), []byte(strings.ToLower(expected))) == 1
}

func copyVerified(record binaryRecord, destination string) error {
	path, err := executableFile(record.Path)
	if err != nil {
		return err
	}
	source, err := os.Open(path)
	if err != nil {
		return errors.New("cannot reopen verified executable")
	}
	defer source.Close()
	target, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0700)
	if err != nil {
		return errors.New("cannot create private executable snapshot")
	}
	hash := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(target, hash), io.LimitReader(source, maxBinarySize+1))
	closeErr := target.Close()
	if copyErr != nil || closeErr != nil || n > maxBinarySize || !equalDigest(hex.EncodeToString(hash.Sum(nil)), record.SHA256) {
		return errors.New("registered executable changed or could not be copied; verify its SHA256 again")
	}
	return nil
}

func copyDependency(source, destination string) error {
	if err := noSymlinks(source, false); err != nil {
		return err
	}
	file, err := os.Open(source)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 32<<20 {
		return errors.New("invalid local dependency file")
	}
	out, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, io.LimitReader(file, 32<<20))
	closeErr := out.Close()
	if err != nil {
		return err
	}
	return closeErr
}

func (m *Manager) saveRegistry() error {
	data, err := json.Marshal(m.verified)
	if err != nil {
		return errors.New("cannot encode verified engine registry")
	}
	file, err := os.CreateTemp(m.engineDir, ".verified-*.json")
	if err != nil {
		return errors.New("cannot write verified engine registry")
	}
	temporary := file.Name()
	defer os.Remove(temporary)
	if err = file.Chmod(0600); err == nil {
		_, err = file.Write(data)
	}
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil || closeErr != nil {
		return errors.New("cannot flush private engine registry")
	}
	path := filepath.Join(m.engineDir, "verified.json")
	if err = noSymlinks(path, true); err != nil {
		return err
	}
	if err = os.Rename(temporary, path); err == nil {
		return nil
	}
	// Windows may reject replacing an existing destination. Preserve a backup
	// for rollback; never delete the current registry before the new file exists.
	backup := temporary + ".old"
	if err = os.Rename(path, backup); err != nil {
		return errors.New("cannot replace engine registry")
	}
	if err = os.Rename(temporary, path); err != nil {
		os.Rename(backup, path)
		return errors.New("cannot commit engine registry")
	}
	os.Remove(backup)
	return nil
}
