package store

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/nikvpn-iran/nikvpn-war/internal/model"
)

const testPassphrase = "river amber sunset marble 42"

func testProfile() model.Profile {
	return model.Profile{ID: "profile-1", Name: "private profile", Engine: "tor", Role: "client", ProxyURL: "socks5://alice:secret-proxy-password@127.0.0.1:9050", Secret: "private-state-secret", Resolvers: []string{"1.1.1.1"}, CreatedAt: time.Now().UTC().Format(time.RFC3339Nano), Enabled: true}
}

func TestEncryptedPersistenceAndSnapshotIsolation(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	p := testProfile()
	var retained *model.State
	if err = s.Update(func(state *model.State) error {
		state.Profiles = append(state.Profiles, p)
		retained = state
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	retained.Profiles[0].Secret = "changed after commit"
	retained.Profiles[0].Resolvers[0] = "changed after commit"
	snapshot := s.Snapshot()
	snapshot.Profiles[0].Secret = "changed snapshot"
	snapshot.Profiles[0].Resolvers[0] = "changed snapshot"
	if got := s.Snapshot().Profiles[0]; got.Secret != p.Secret || got.Resolvers[0] != "1.1.1.1" {
		t.Fatal("state aliases an externally mutable snapshot")
	}
	disk, err := os.ReadFile(filepath.Join(dir, "state.enc"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(disk, []byte(p.Secret)) || bytes.Contains(disk, []byte(p.ProxyURL)) {
		t.Fatal("credentials were stored in plaintext")
	}
	opened, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(opened.Snapshot(), s.Snapshot()) {
		t.Fatal("reopened state differs")
	}
	if runtime.GOOS != "windows" {
		for _, filename := range []string{"local.key", "state.enc"} {
			info, err := os.Stat(filepath.Join(dir, filename))
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != 0600 {
				t.Fatalf("%s mode = %o", filename, info.Mode().Perm())
			}
		}
	}
	before := s.Snapshot()
	if err := s.Update(func(state *model.State) error { state.Profiles = nil; return errors.New("abort") }); err == nil {
		t.Fatal("aborted update succeeded")
	}
	if !reflect.DeepEqual(before, s.Snapshot()) {
		t.Fatal("failed transaction changed state")
	}
}

func TestPortableBackupAuthenticationAndAtomicRestore(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Update(func(state *model.State) error { state.Profiles = append(state.Profiles, testProfile()); return nil }); err != nil {
		t.Fatal(err)
	}
	expected := s.Snapshot()
	backup, err := s.Export(testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(backup, []byte(testProfile().Secret)) {
		t.Fatal("backup is plaintext")
	}
	destination, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err = destination.Restore(backup, testPassphrase); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(expected, destination.Snapshot()) {
		t.Fatal("portable backup did not roundtrip")
	}
	before := destination.Snapshot()
	if err = destination.Restore(backup, "wrong but long enough password"); err == nil {
		t.Fatal("wrong backup password accepted")
	}
	tampered := append([]byte{}, backup...)
	tampered[len(tampered)-1] ^= 1
	if err = destination.Restore(tampered, testPassphrase); err == nil {
		t.Fatal("tampered ciphertext accepted")
	}
	headerTamper := append([]byte{}, backup...)
	headerTamper[len(backupMagic)] ^= 1
	if err = destination.Restore(headerTamper, testPassphrase); err == nil {
		t.Fatal("tampered KDF header accepted")
	}
	if !reflect.DeepEqual(before, destination.Snapshot()) {
		t.Fatal("rejected backup replaced valid state")
	}
	for _, weak := range []string{"short", "aaaaaaaaaaaaaaaa", "password123456"} {
		if _, err = s.Export(weak); err == nil {
			t.Errorf("weak passphrase %q accepted", weak)
		}
	}
}

func TestRestoreRejectsAuthenticatedInvalidStateAndPaths(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	before := s.Snapshot()
	invalid := defaultState()
	p := testProfile()
	p.BinaryPath = filepath.Join(t.TempDir(), "untrusted.exe")
	invalid.Profiles = []model.Profile{p}
	plain, err := json.Marshal(invalid)
	if err != nil {
		t.Fatal(err)
	}
	header := make([]byte, len(backupMagic)+4+16)
	copy(header, backupMagic)
	header[len(backupMagic)+0] = byte(backupIterations >> 24)
	header[len(backupMagic)+1] = byte((backupIterations >> 16) & 255)
	header[len(backupMagic)+2] = byte((backupIterations >> 8) & 255)
	header[len(backupMagic)+3] = byte(backupIterations & 255)
	key := deriveKey([]byte(testPassphrase), header[len(backupMagic)+4:], backupIterations)
	backup, err := seal(key, header, plain)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Restore(backup, testPassphrase); err == nil {
		t.Fatal("authenticated backup prescribed an executable outside approved directory")
	}
	if !reflect.DeepEqual(before, s.Snapshot()) {
		t.Fatal("invalid restore changed state")
	}
	if err = s.Update(func(state *model.State) error {
		state.Profiles = []model.Profile{testProfile(), testProfile()}
		return nil
	}); err == nil {
		t.Fatal("duplicate IDs accepted")
	}
	if err = s.Update(func(state *model.State) error { state.Settings.ActiveProfileID = "missing"; return nil }); err == nil {
		t.Fatal("dangling active profile accepted")
	}
	if err = s.Update(func(state *model.State) error { state.Settings.ProbeURL = "http://example.com"; return nil }); err == nil {
		t.Fatal("plaintext health target accepted")
	}
	if err = s.Update(func(state *model.State) error {
		state.Results = []model.ProbeResult{{ID: "result", Kind: "tcp", Status: "healthy", Vantage: "direct", TestedAt: time.Now().UTC().Format(time.RFC3339Nano)}}
		return nil
	}); err == nil {
		t.Fatal("raw TCP was accepted as healthy")
	}
}

func TestCorruptLocalStateAndMissingKeyNeverOverwrite(t *testing.T) {
	dir := t.TempDir()
	_, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "state.enc")
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	data[len(data)-1] ^= 1
	if err = os.WriteFile(file, data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = Open(dir); err == nil {
		t.Fatal("corrupt local state opened")
	}
	actual, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, actual) {
		t.Fatal("corrupt state was overwritten")
	}
	if err = os.Remove(filepath.Join(dir, "local.key")); err != nil {
		t.Fatal(err)
	}
	if _, err = Open(dir); err == nil {
		t.Fatal("new key generated over encrypted state")
	}
}

func TestConcurrentUpdatesAndBoundedHistory(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			err := s.Update(func(state *model.State) error {
				state.Nodes = append(state.Nodes, model.Node{ID: string(rune('a' + index)), Name: "node", Host: "127.0.0.1", Port: 22})
				return nil
			})
			if err != nil {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	if len(s.Snapshot().Nodes) != 8 {
		t.Fatal("concurrent update lost data")
	}
	if err := s.Update(func(state *model.State) error {
		for i := 0; i < MaxEvents+20; i++ {
			state.Events = append(state.Events, model.Event{ID: "event-" + strconv.Itoa(i), Time: time.Now().UTC().Format(time.RFC3339Nano), Level: "info", Message: "event"})
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(s.Snapshot().Events) != MaxEvents {
		t.Fatal("history was not bounded")
	}
}

func TestPBKDF2KnownVector(t *testing.T) {
	if got := hex.EncodeToString(deriveKey([]byte("password"), []byte("salt"), 2)); got != "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43" {
		t.Fatalf("PBKDF2 output = %s", got)
	}
}
