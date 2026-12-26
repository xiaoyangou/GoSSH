// Package vault encrypts credentials using AES-256-GCM with record-bound AAD.
package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

type Vault struct{ aead cipher.AEAD }

func New(key []byte) (*Vault, error) {
	if len(key) != 32 {
		return nil, errors.New("master key must contain 32 bytes")
	}
	b, e := aes.NewCipher(key)
	if e != nil {
		return nil, e
	}
	a, e := cipher.NewGCM(b)
	return &Vault{a}, e
}
func Load(path string, create bool) (*Vault, error) {
	if err := keyDirectory(filepath.Dir(path)); err != nil {
		return nil, err
	}
	st, err := os.Lstat(path)
	if os.IsNotExist(err) && create {
		if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return nil, err
		}
		key := make([]byte, 32)
		if _, err = io.ReadFull(rand.Reader, key); err != nil {
			return nil, err
		}
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return nil, err
		}
		if _, err = f.Write(key); err == nil {
			err = f.Sync()
		}
		for i := range key {
			key[i] = 0
		}
		closeErr := f.Close()
		if err != nil || closeErr != nil {
			_ = os.Remove(path)
			if err != nil {
				return nil, err
			}
			return nil, closeErr
		}
		dir, err := os.Open(filepath.Dir(path))
		if err != nil {
			return nil, err
		}
		err = dir.Sync()
		_ = dir.Close()
		if err != nil {
			return nil, err
		}
	}
	st, err = os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() != 32 || st.Mode().Perm()&0077 != 0 {
		return nil, errors.New("master key must be a 32-byte regular non-symlink file with permissions 0600 or stricter")
	}
	// NOFOLLOW and NONBLOCK close the Lstat/open race for symlinks and FIFOs;
	// the descriptor is checked again before any read. Production is Linux.
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(st, opened) || !opened.Mode().IsRegular() || opened.Size() != 32 || opened.Mode().Perm()&0077 != 0 {
		return nil, errors.New("master key changed while opening")
	}
	b, err := io.ReadAll(io.LimitReader(f, 33))
	if err != nil {
		return nil, err
	}
	defer func() {
		for i := range b {
			b[i] = 0
		}
	}()
	return New(b)
}

func keyDirectory(directory string) error {
	abs, err := filepath.Abs(directory)
	if err != nil {
		return err
	}
	current := string(filepath.Separator)
	for _, part := range strings.Split(strings.TrimPrefix(abs, string(filepath.Separator)), string(filepath.Separator)) {
		if part == "" {
			continue
		}
		current = filepath.Join(current, part)
		st, err := os.Lstat(current)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		if !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
			return errors.New("master key directory must not contain symlinks")
		}
	}
	return nil
}
func (v *Vault) Seal(id string, b []byte) (string, error) {
	nonce := make([]byte, v.aead.NonceSize())
	if _, e := rand.Read(nonce); e != nil {
		return "", e
	}
	out := v.aead.Seal(nonce, nonce, b, []byte("cloudssh-credentials-v1:"+id))
	return base64.RawStdEncoding.EncodeToString(out), nil
}
func (v *Vault) Open(id, sealed string) ([]byte, error) {
	b, e := base64.RawStdEncoding.DecodeString(sealed)
	if e != nil || len(b) < v.aead.NonceSize() {
		return nil, errors.New("invalid encrypted credential")
	}
	n := v.aead.NonceSize()
	return v.aead.Open(nil, b[:n], b[n:], []byte("cloudssh-credentials-v1:"+id))
}
