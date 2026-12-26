package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cloudssh/internal/config"
	"cloudssh/internal/service"
	"cloudssh/internal/store"
	"cloudssh/internal/vault"
	"golang.org/x/sys/unix"
)

type maintenanceFixture struct {
	Config     config.Config
	ConfigPath string
	DB         *store.Store
	Root       string
}

func fixture(t *testing.T) maintenanceFixture {
	t.Helper()
	root := t.TempDir()
	c := config.Default()
	c.DataDir = filepath.Join(root, "data")
	c.MasterKey = filepath.Join(root, "secrets", "master.key")
	c.PublicURL = "https://gateway.example"
	v, err := vault.Load(c.MasterKey, true)
	if err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(filepath.Join(c.DataDir, "cloudssh.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	sealed, err := v.Seal("fixture-host", []byte(`{"password":"test-only-local-fixture"}`))
	if err != nil {
		t.Fatal(err)
	}
	if err = db.Put("hosts", "fixture-host", service.Host{ID: "fixture-host", Name: "Local test fixture", Encrypted: sealed}); err != nil {
		t.Fatal(err)
	}
	if err = os.MkdirAll(filepath.Join(c.DataDir, "logs", "session"), 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(c.DataDir, "logs", "session", "0001.log"), []byte("test output\n"), 0600); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(root, "config.json")
	raw, _ := json.Marshal(c)
	if err = os.WriteFile(configPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return maintenanceFixture{Config: c, ConfigPath: configPath, DB: db, Root: root}
}

func targetConfig(t *testing.T) config.Config {
	t.Helper()
	root := t.TempDir()
	c := config.Default()
	c.DataDir = filepath.Join(root, "restored-data")
	c.MasterKey = filepath.Join(root, "restored-key", "master.key")
	return c
}

type archiveEntry struct {
	Name string
	Data []byte
	Type byte
	Size int64
}

func writeTestArchive(t *testing.T, entries []archiveEntry) string {
	t.Helper()
	name := filepath.Join(t.TempDir(), "input.tar.gz")
	f, err := os.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	for _, entry := range entries {
		kind := entry.Type
		if kind == 0 {
			kind = tar.TypeReg
		}
		size := entry.Size
		if size == 0 {
			size = int64(len(entry.Data))
		}
		if err = tw.WriteHeader(&tar.Header{Name: entry.Name, Mode: 0600, Typeflag: kind, Size: size, Linkname: "/tmp/should-not-follow"}); err != nil {
			t.Fatal(err)
		}
		if len(entry.Data) > 0 {
			if _, err = tw.Write(entry.Data); err != nil {
				t.Fatal(err)
			}
		}
	}
	_ = tw.Close()
	if err = gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	return name
}
func readTestArchive(t *testing.T, name string) []archiveEntry {
	t.Helper()
	f, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	var out []archiveEntry
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, archiveEntry{Name: h.Name, Data: data, Type: h.Typeflag})
	}
	return out
}

func assertNoRestoredData(t *testing.T, c config.Config) {
	t.Helper()
	if _, err := os.Lstat(c.MasterKey); !os.IsNotExist(err) {
		t.Fatalf("failed restore left a key: %v", err)
	}
	entries, err := os.ReadDir(c.DataDir)
	if os.IsNotExist(err) {
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.Name() != "service.lock" {
			t.Fatalf("failed restore left %s", entry.Name())
		}
	}
}

func TestMaintenanceBackupRestoreRoundTrip(t *testing.T) {
	f := fixture(t)
	archive := filepath.Join(f.Root, "backup.tar.gz")
	if err := backup(f.Config, f.ConfigPath, archive, f.DB); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(archive)
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatal("backup must be private", err)
	}
	entries := readTestArchive(t, archive)
	if len(entries) != 4 {
		t.Fatalf("unexpected archive members: %d", len(entries))
	}
	c := targetConfig(t)
	if err := restore(c, archive); err != nil {
		t.Fatal(err)
	}
	if err := verifyRestoredDatabase(filepath.Join(c.DataDir, "cloudssh.db"), c.MasterKey); err != nil {
		t.Fatal(err)
	}
	log, err := os.ReadFile(filepath.Join(c.DataDir, "logs", "session", "0001.log"))
	if err != nil || string(log) != "test output\n" {
		t.Fatal("log not preserved", err)
	}
	if _, err = os.Stat(filepath.Join(c.DataDir, ".restore-in-progress")); !os.IsNotExist(err) {
		t.Fatal("completed restore retained marker")
	}
	if err := restore(c, archive); err == nil {
		t.Fatal("restore overwrote an existing database/key")
	}
	if err := verifyRestoredDatabase(filepath.Join(c.DataDir, "cloudssh.db"), c.MasterKey); err != nil {
		t.Fatal("failed second restore damaged valid data", err)
	}
}

func TestMaintenanceRestoreRejectsTraversalLinksAndIncompleteArchives(t *testing.T) {
	badEntries := [][]archiveEntry{
		{{Name: "data/logs/../../outside", Data: []byte("bad")}},
		{{Name: "/absolute", Data: []byte("bad")}},
		{{Name: "data/logs/link", Type: tar.TypeSymlink}},
		{{Name: "data/logs/hardlink", Type: tar.TypeLink}},
		{{Name: "secrets/master.key", Data: bytes.Repeat([]byte{1}, 32)}},
		{{Name: "data/cloudssh.db", Data: []byte("not a database")}, {Name: "secrets/master.key", Data: bytes.Repeat([]byte{1}, 32)}},
		{{Name: "data/logs/file", Data: []byte("first")}, {Name: "data/logs/file", Data: []byte("second")}},
		{{Name: "data/logs/too-large", Size: 8<<30 + 1}},
	}
	for i, entries := range badEntries {
		t.Run(string(rune('a'+i)), func(t *testing.T) {
			c := targetConfig(t)
			if err := restore(c, writeTestArchive(t, entries)); err == nil {
				t.Fatal("malicious/incomplete archive accepted")
			}
			assertNoRestoredData(t, c)
		})
	}
}

func TestMaintenanceRestoreRejectsPreexistingSymlinks(t *testing.T) {
	c := targetConfig(t)
	outside := t.TempDir()
	if err := os.MkdirAll(c.DataDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(c.DataDir, "logs")); err != nil {
		t.Fatal(err)
	}
	archive := writeTestArchive(t, []archiveEntry{{Name: "data/logs/escape", Data: []byte("unauthorized")}})
	if err := restore(c, archive); err == nil {
		t.Fatal("existing logs symlink accepted")
	}
	if _, err := os.Stat(filepath.Join(outside, "escape")); !os.IsNotExist(err) {
		t.Fatal("restore escaped to outside path")
	}
	c = targetConfig(t)
	if err := os.MkdirAll(filepath.Dir(c.MasterKey), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "missing"), c.MasterKey); err != nil {
		t.Fatal(err)
	}
	if err := restore(c, archive); err == nil {
		t.Fatal("dangling master key symlink accepted")
	}
}

func TestMaintenanceRestoreChecksumAndKeyMismatchLeaveNoPartialCommit(t *testing.T) {
	f := fixture(t)
	archive := filepath.Join(f.Root, "backup.tar.gz")
	if err := backup(f.Config, f.ConfigPath, archive, f.DB); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	data[len(data)-5] ^= 0xff
	broken := filepath.Join(f.Root, "bad-crc.tar.gz")
	if err = os.WriteFile(broken, data, 0600); err != nil {
		t.Fatal(err)
	}
	c := targetConfig(t)
	if err = restore(c, broken); err == nil {
		t.Fatal("gzip checksum mismatch accepted")
	}
	assertNoRestoredData(t, c)
	entries := readTestArchive(t, archive)
	for i := range entries {
		if entries[i].Name == "secrets/master.key" {
			entries[i].Data = bytes.Repeat([]byte{7}, 32)
		}
	}
	c = targetConfig(t)
	if err = restore(c, writeTestArchive(t, entries)); err == nil {
		t.Fatal("wrong master key accepted")
	}
	assertNoRestoredData(t, c)
}

func TestMaintenanceBackupRejectsSelfInclusionAndSymlinks(t *testing.T) {
	f := fixture(t)
	if err := backup(f.Config, f.ConfigPath, filepath.Join(f.Config.DataDir, "logs", "self.tar.gz"), f.DB); err == nil {
		t.Fatal("self-inclusive backup accepted")
	}
	if err := os.Symlink(f.Config.MasterKey, filepath.Join(f.Config.DataDir, "logs", "leak")); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(f.Root, "rejected.tar.gz")
	if err := backup(f.Config, f.ConfigPath, archive, f.DB); err == nil {
		t.Fatal("backup followed symlink")
	}
	if _, err := os.Stat(archive); !os.IsNotExist(err) {
		t.Fatal("failed backup left partial secret archive")
	}
}

func TestMaintenancePasswordFileBoundsAndTypes(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "password")
	if err := os.WriteFile(file, []byte("test-only-password\r\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := readPassword(file); err != nil || got != "test-only-password" {
		t.Fatal("password file failed", err)
	}
	if err := os.Chmod(file, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := readPassword(file); err == nil {
		t.Fatal("world-readable password file accepted")
	}
	if err := os.Chmod(file, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, bytes.Repeat([]byte("x"), 4097), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readPassword(file); err == nil {
		t.Fatal("oversized password file accepted")
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readPassword(link); err == nil {
		t.Fatal("symlink password file accepted")
	}
	fifo := filepath.Join(root, "fifo")
	if err := unix.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readPassword(fifo); err == nil {
		t.Fatal("FIFO password file accepted")
	}
}

func TestMaintenanceRotationAndRecoveryAtBothCommitStates(t *testing.T) {
	f := fixture(t)
	oldKey, _ := os.ReadFile(f.Config.MasterKey)
	if err := rotate(f.Config, f.DB, false); err != nil {
		t.Fatal(err)
	}
	newKey, _ := os.ReadFile(f.Config.MasterKey)
	if bytes.Equal(oldKey, newKey) {
		t.Fatal("rotation reused key")
	}
	var h service.Host
	if err := f.DB.Get("hosts", "fixture-host", &h); err != nil {
		t.Fatal(err)
	}
	oldVault, _ := vault.New(oldKey)
	if _, err := oldVault.Open(h.ID, h.Encrypted); err == nil {
		t.Fatal("old key decrypts new ciphertext")
	}
	newVault, _ := vault.New(newKey)
	if _, err := newVault.Open(h.ID, h.Encrypted); err != nil {
		t.Fatal(err)
	}
	for _, committed := range []bool{false, true} {
		t.Run(map[bool]string{false: "before_database_commit", true: "after_database_commit"}[committed], func(t *testing.T) {
			f := fixture(t)
			staged := make([]byte, 32)
			if _, err := rand.Read(staged); err != nil {
				t.Fatal(err)
			}
			v, _ := vault.New(staged)
			if committed {
				var h service.Host
				if err := f.DB.Get("hosts", "fixture-host", &h); err != nil {
					t.Fatal(err)
				}
				h.Encrypted, _ = v.Seal(h.ID, []byte(`{"password":"test-only-local-fixture"}`))
				if err := f.DB.Put("hosts", h.ID, h); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(f.Config.MasterKey+".next", staged, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(f.Config.MasterKey+".rotation", []byte("interrupted test"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := rotate(f.Config, f.DB, true); err != nil {
				t.Fatal(err)
			}
			key, err := vault.Load(f.Config.MasterKey, false)
			if err != nil {
				t.Fatal(err)
			}
			var h service.Host
			_ = f.DB.Get("hosts", "fixture-host", &h)
			if _, err = key.Open(h.ID, h.Encrypted); err != nil {
				t.Fatal("recovered key does not decrypt database", err)
			}
			for _, suffix := range []string{".next", ".rotation"} {
				if _, err = os.Stat(f.Config.MasterKey + suffix); !os.IsNotExist(err) {
					t.Fatal("recovery left marker/stage", suffix)
				}
			}
		})
	}
}

func TestMaintenanceRequiresOfflineLock(t *testing.T) {
	f := fixture(t)
	unlock, err := lockData(f.Config)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	err = run([]string{"backup", "-config", f.ConfigPath, "-output", filepath.Join(f.Root, "should-not-exist.tar.gz")})
	if err == nil || !strings.Contains(err.Error(), "stop GoSSH") {
		t.Fatal("maintenance bypassed running-service lock", err)
	}
}
