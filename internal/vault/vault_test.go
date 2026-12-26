package vault

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestCredentialEncryptionNonceAADAndTampering(t *testing.T) {
	v, err := New(bytes.Repeat([]byte{3}, 32))
	if err != nil {
		t.Fatal(err)
	}
	a, err := v.Seal("host-a", []byte("temporary credential"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := v.Seal("host-a", []byte("temporary credential"))
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatal("nonce reuse for same record")
	}
	p, err := v.Open("host-a", a)
	if err != nil || string(p) != "temporary credential" {
		t.Fatal("roundtrip failed", err)
	}
	if _, err = v.Open("host-b", a); err == nil {
		t.Fatal("credential copied across record identity")
	}
	raw, _ := base64.RawStdEncoding.DecodeString(a)
	raw[len(raw)-1] ^= 1
	if _, err = v.Open("host-a", base64.RawStdEncoding.EncodeToString(raw)); err == nil {
		t.Fatal("tamper accepted")
	}
}

func TestPrivateKeyCreateAndReload(t *testing.T) {
	file := filepath.Join(t.TempDir(), "private", "master.key")
	v, err := Load(file, true)
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(file)
	if err != nil || st.Size() != 32 || st.Mode().Perm() != 0600 {
		t.Fatal("wrong key size/permissions", err)
	}
	ciphertext, err := v.Seal("id", []byte("sample"))
	if err != nil {
		t.Fatal(err)
	}
	again, err := Load(file, true)
	if err != nil {
		t.Fatal(err)
	}
	if value, err := again.Open("id", ciphertext); err != nil || string(value) != "sample" {
		t.Fatal("existing key replaced", err)
	}
}

func TestRejectUnsafeKeyFilesWithoutBlocking(t *testing.T) {
	root := t.TempDir()
	for _, size := range []int{0, 31, 33, 1 << 20} {
		file := filepath.Join(root, "bad-size")
		if err := os.WriteFile(file, make([]byte, size), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(file, false); err == nil {
			t.Fatalf("accepted %d-byte key", size)
		}
	}
	file := filepath.Join(root, "public")
	if err := os.WriteFile(file, make([]byte, 32), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(file, false); err == nil {
		t.Fatal("publicly readable key accepted")
	}
	if err := os.Chmod(file, 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(link, false); err == nil {
		t.Fatal("symlink key accepted")
	}
	fifo := filepath.Join(root, "fifo")
	if err := unix.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(fifo, false); err == nil {
		t.Fatal("FIFO key accepted")
	}
	linkedDirectory := filepath.Join(root, "linked-directory")
	if err := os.Symlink(root, linkedDirectory); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(filepath.Join(linkedDirectory, "new-key"), true); err == nil {
		t.Fatal("symlink directory accepted")
	}
}
