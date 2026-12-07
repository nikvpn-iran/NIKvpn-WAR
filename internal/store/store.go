// Package store keeps the application's state in an authenticated encrypted file.
// The local key protects against accidental disclosure of the state file; a user
// who can read both the key and the state can decrypt it. Portable backups use a
// separate, password-derived key and never contain the local key.
package store

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/nikvpn-iran/nikvpn-war/internal/model"
)

const (
	MaxProfiles      = 512
	MaxNodes         = 512
	MaxEvents        = 1000
	MaxResults       = 1000
	MaxStateBytes    = 16 << 20
	MaxBackupBytes   = MaxStateBytes + 128
	backupIterations = 600000
	localMagic       = "NKVLOCAL1"
	backupMagic      = "NKVBACK1"
)

type Store struct {
	mu    sync.RWMutex
	dir   string
	key   []byte
	state model.State
}

// Open opens a single application's data directory. All calls through the
// returned Store are serialized; the application must use one Store per data
// directory (multiple independently running writers are not supported).
func Open(dir string) (*Store, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("data directory is required")
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if err = os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("create data directory: %w", err)
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("data directory must be a real directory")
	}
	if err = restrictPrivate(dir, true); err != nil {
		return nil, fmt.Errorf("restrict data directory: %w", err)
	}
	s := &Store{dir: dir}
	statePath := filepath.Join(dir, "state.enc")
	_, stateErr := os.Lstat(statePath)
	keyPath := filepath.Join(dir, "local.key")
	key, err := readPrivate(keyPath, 32)
	if errors.Is(err, os.ErrNotExist) {
		if stateErr == nil {
			return nil, errors.New("local key is missing; existing state was not changed")
		}
		if !errors.Is(stateErr, os.ErrNotExist) {
			return nil, fmt.Errorf("inspect state: %w", stateErr)
		}
		key = make([]byte, 32)
		if _, err = rand.Read(key); err != nil {
			return nil, err
		}
		f, createErr := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if createErr != nil {
			return nil, fmt.Errorf("create local key: %w", createErr)
		}
		err = restrictPrivate(keyPath, false)
		if err == nil {
			_, err = f.Write(key)
		}
		if err == nil {
			err = f.Sync()
		}
		closeErr := f.Close()
		if err == nil {
			err = closeErr
		}
		if err != nil {
			return nil, fmt.Errorf("write local key: %w", err)
		}
	} else if err != nil {
		return nil, fmt.Errorf("read local key: %w", err)
	}
	if len(key) != 32 {
		return nil, errors.New("invalid local key length")
	}
	s.key = key
	data, err := readPrivate(statePath, MaxStateBytes+128)
	if errors.Is(err, os.ErrNotExist) {
		s.state = defaultState()
		if err = s.save(s.state); err != nil {
			return nil, err
		}
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read encrypted state: %w", err)
	}
	plain, err := openLocal(key, data)
	if err != nil {
		return nil, errors.New("encrypted state authentication failed; state was not changed")
	}
	defer wipe(plain)
	if err = decodeState(plain, &s.state); err != nil {
		return nil, fmt.Errorf("invalid saved state: %w", err)
	}
	if err = s.validate(s.state); err != nil {
		return nil, fmt.Errorf("invalid saved state: %w", err)
	}
	normalize(&s.state)
	return s, nil
}

// EngineDirectory is the sole approved executable directory for the HTTP API.
func (s *Store) EngineDirectory() string { return filepath.Join(s.dir, "engines") }

func defaultState() model.State {
	return model.State{Version: 1, Profiles: []model.Profile{}, Nodes: []model.Node{},
		Events: []model.Event{}, Results: []model.ProbeResult{},
		Settings: model.Settings{Theme: "dark", Language: "fa", ProbeURL: "https://www.gstatic.com/generate_204", TimeoutSeconds: 10, Concurrency: 3}}
}

func (s *Store) Snapshot() model.State {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return clone(s.state)
}

// Update only publishes a snapshot after its validation and durable file write
// succeed. The callback owns its copy, so retained pointers cannot mutate state.
func (s *Store) Update(fn func(*model.State) error) error {
	if fn == nil {
		return errors.New("update function is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	next := clone(s.state)
	if err := fn(&next); err != nil {
		return err
	}
	if len(next.Events) > MaxEvents {
		next.Events = append([]model.Event{}, next.Events[len(next.Events)-MaxEvents:]...)
	}
	if len(next.Results) > MaxResults {
		next.Results = append([]model.ProbeResult{}, next.Results[len(next.Results)-MaxResults:]...)
	}
	normalize(&next)
	if err := s.validate(next); err != nil {
		return err
	}
	if err := s.save(next); err != nil {
		return err
	}
	s.state = clone(next)
	return nil
}

func (s *Store) Export(passphrase string) ([]byte, error) {
	if err := validatePassphrase(passphrase); err != nil {
		return nil, err
	}
	state := s.Snapshot()
	// Executable paths belong to this machine, not a portable backup. A restored
	// profile must use a newly verified local binary before it can launch one.
	for i := range state.Profiles {
		state.Profiles[i].BinaryPath = ""
	}
	plain, err := json.Marshal(state)
	if err != nil {
		return nil, err
	}
	defer wipe(plain)
	if len(plain) > MaxStateBytes {
		return nil, errors.New("state exceeds backup size limit")
	}
	header := make([]byte, len(backupMagic)+4+16)
	copy(header, backupMagic)
	binary.BigEndian.PutUint32(header[len(backupMagic):], backupIterations)
	if _, err = rand.Read(header[len(backupMagic)+4:]); err != nil {
		return nil, err
	}
	key := deriveKey([]byte(passphrase), header[len(backupMagic)+4:], backupIterations)
	defer wipe(key)
	return seal(key, header, plain)
}

func (s *Store) Restore(data []byte, passphrase string) error {
	if err := validatePassphrase(passphrase); err != nil {
		return err
	}
	const headerSize = len(backupMagic) + 4 + 16
	if len(data) < headerSize+12+16 || len(data) > MaxBackupBytes {
		return errors.New("invalid backup size")
	}
	if string(data[:len(backupMagic)]) != backupMagic {
		return errors.New("unsupported backup format")
	}
	// A fixed, versioned work factor prevents an unauthenticated header from
	// asking the server to perform an unbounded KDF computation.
	if binary.BigEndian.Uint32(data[len(backupMagic):]) != backupIterations {
		return errors.New("unsupported backup key derivation")
	}
	key := deriveKey([]byte(passphrase), data[len(backupMagic)+4:headerSize], backupIterations)
	defer wipe(key)
	plain, err := unseal(key, data[:headerSize], data[headerSize:])
	if err != nil {
		return errors.New("backup authentication failed: incorrect passphrase or damaged backup")
	}
	defer wipe(plain)
	var next model.State
	if err = decodeState(plain, &next); err != nil {
		return fmt.Errorf("invalid backup state: %w", err)
	}
	if err = s.validate(next); err != nil {
		return fmt.Errorf("invalid backup state: %w", err)
	}
	normalize(&next)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err = s.save(next); err != nil {
		return err
	}
	s.state = clone(next)
	return nil
}

func (s *Store) save(state model.State) error {
	plain, err := json.Marshal(state)
	if err != nil {
		return err
	}
	defer wipe(plain)
	if len(plain) > MaxStateBytes {
		return errors.New("state exceeds storage size limit")
	}
	data, err := seal(s.key, []byte(localMagic), plain)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(s.dir, ".state-*.tmp")
	if err != nil {
		return fmt.Errorf("create state transaction: %w", err)
	}
	temp := f.Name()
	defer os.Remove(temp)
	if err = restrictPrivate(temp, false); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return fmt.Errorf("write state transaction: %w", err)
	}
	target := filepath.Join(s.dir, "state.enc")
	if info, inspectErr := os.Lstat(target); inspectErr == nil && (!info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0) {
		return errors.New("state destination must be a regular file")
	} else if inspectErr != nil && !errors.Is(inspectErr, os.ErrNotExist) {
		return inspectErr
	}
	// Go uses replacement semantics on Windows as well (MoveFileEx). Never
	// remove the old state first: a failed replacement must leave it available.
	if err = os.Rename(temp, target); err != nil {
		return fmt.Errorf("replace encrypted state: %w", err)
	}
	if runtime.GOOS != "windows" {
		d, openErr := os.Open(s.dir)
		if openErr == nil {
			_ = d.Sync()
			_ = d.Close()
		}
	}
	return nil
}

func readPrivate(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("private file must be a regular file")
	}
	if info.Size() > limit {
		return nil, errors.New("private file exceeds size limit")
	}
	if err = restrictPrivate(path, false); err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(data)) > limit {
		err = errors.New("private file exceeds size limit")
	}
	return data, err
}

func seal(key, header, plain []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return nil, err
	}
	out := append(append([]byte{}, header...), nonce...)
	return gcm.Seal(out, nonce, plain, header), nil
}

func unseal(key, header, data []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(data) < gcm.NonceSize()+gcm.Overhead() {
		return nil, errors.New("truncated encrypted data")
	}
	return gcm.Open(nil, data[:gcm.NonceSize()], data[gcm.NonceSize():], header)
}

func openLocal(key, data []byte) ([]byte, error) {
	if len(data) < len(localMagic) || string(data[:len(localMagic)]) != localMagic {
		return nil, errors.New("unsupported state format")
	}
	return unseal(key, data[:len(localMagic)], data[len(localMagic):])
}

// deriveKey is PBKDF2-HMAC-SHA256, one 32-byte block. HMAC state is reused to
// avoid an allocation for each iteration. Format version 1 fixes this PRF.
func deriveKey(password, salt []byte, iterations int) []byte {
	mac := hmac.New(sha256.New, password)
	mac.Write(salt)
	mac.Write([]byte{0, 0, 0, 1})
	u := mac.Sum(nil)
	out := append([]byte{}, u...)
	for i := 1; i < iterations; i++ {
		mac.Reset()
		mac.Write(u)
		u = mac.Sum(u[:0])
		for j := range out {
			out[j] ^= u[j]
		}
	}
	wipe(u)
	return out
}

func validatePassphrase(value string) error {
	if !utf8.ValidString(value) || len(value) > 1024 || utf8.RuneCountInString(value) < 12 {
		return errors.New("backup passphrase must contain at least 12 characters and at most 1024 bytes")
	}
	unique := map[rune]bool{}
	for _, r := range value {
		if !unicode.IsSpace(r) {
			unique[r] = true
		}
		if unicode.IsControl(r) {
			return errors.New("backup passphrase cannot contain control characters")
		}
	}
	if len(unique) < 5 {
		return errors.New("backup passphrase is too repetitive")
	}
	lower := strings.ToLower(strings.TrimSpace(value))
	for _, weak := range []string{"password123456", "password12345", "123456789012", "1234567890123456", "abcdefghijkl", "qwertyuiop123", "qwertyuiopasdf"} {
		if lower == weak {
			return errors.New("choose a less predictable backup passphrase")
		}
	}
	return nil
}

func decodeState(data []byte, state *model.State) error {
	if len(data) > MaxStateBytes {
		return errors.New("state exceeds size limit")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(state); err != nil {
		return err
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		return errors.New("state must contain exactly one JSON object")
	}
	return nil
}

func normalize(state *model.State) {
	if state.Profiles == nil {
		state.Profiles = []model.Profile{}
	}
	if state.Nodes == nil {
		state.Nodes = []model.Node{}
	}
	if state.Events == nil {
		state.Events = []model.Event{}
	}
	if state.Results == nil {
		state.Results = []model.ProbeResult{}
	}
	for i := range state.Profiles {
		if state.Profiles[i].Resolvers == nil {
			state.Profiles[i].Resolvers = []string{}
		}
	}
}

func clone(state model.State) model.State {
	state.Profiles = append([]model.Profile{}, state.Profiles...)
	for i := range state.Profiles {
		state.Profiles[i].Resolvers = append([]string{}, state.Profiles[i].Resolvers...)
	}
	state.Nodes = append([]model.Node{}, state.Nodes...)
	state.Events = append([]model.Event{}, state.Events...)
	state.Results = append([]model.ProbeResult{}, state.Results...)
	normalize(&state)
	return state
}

func wipe(value []byte) {
	for i := range value {
		value[i] = 0
	}
}
