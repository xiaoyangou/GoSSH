package main

import (
	"archive/tar"
	"compress/gzip"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"cloudssh/internal/config"
	"cloudssh/internal/service"
	"cloudssh/internal/store"
	"cloudssh/internal/vault"
	"golang.org/x/term"
)

func readPassword(file string) (string, error) {
	if file != "" {
		st, err := os.Lstat(file)
		if err != nil {
			return "", err
		}
		if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
			return "", errors.New("password file must be a regular non-symlink file with mode 0600 or stricter")
		}
		f, err := os.Open(file)
		if err != nil {
			return "", err
		}
		defer f.Close()
		opened, err := f.Stat()
		if err != nil || !os.SameFile(st, opened) {
			return "", errors.New("password file changed while opening")
		}
		b, err := io.ReadAll(io.LimitReader(f, 4097))
		if err != nil {
			return "", err
		}
		if len(b) > 4096 {
			return "", errors.New("password file too large")
		}
		return strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r"), nil
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return "", errors.New("use a terminal prompt or -password-file with mode 0600")
	}
	fmt.Fprint(os.Stderr, "New administrator password (at least 12 characters): ")
	b, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	fmt.Fprint(os.Stderr, "Repeat password: ")
	b2, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	if string(b) != string(b2) {
		return "", errors.New("passwords differ")
	}
	return string(b), nil
}

// noSymlinkDirectory validates every existing component, including the leaf.
// Maintenance runs offline and refuses symlinks instead of following them with
// elevated privileges. Missing components may subsequently be created privately.
func noSymlinkDirectory(directory string) error {
	abs, err := filepath.Abs(directory)
	if err != nil {
		return err
	}
	current := string(filepath.Separator)
	for _, component := range strings.Split(strings.TrimPrefix(abs, string(filepath.Separator)), string(filepath.Separator)) {
		if component == "" {
			continue
		}
		current = filepath.Join(current, component)
		st, err := os.Lstat(current)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		if !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("maintenance directory must not contain symlinks or files: %s", current)
		}
	}
	return nil
}

func syncDirectory(directory string) error {
	f, err := os.Open(directory)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func writeExclusiveSync(name string, contents []byte) error {
	f, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if _, err = f.Write(contents); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	return closeErr
}

func backup(c config.Config, cfgPath, destination string, db *store.Store) error {
	destination, err := filepath.Abs(destination)
	if err != nil {
		return err
	}
	dataDir, err := filepath.Abs(c.DataDir)
	if err != nil {
		return err
	}
	if err = noSymlinkDirectory(filepath.Dir(destination)); err != nil {
		return err
	}
	if err = noSymlinkDirectory(dataDir); err != nil {
		return err
	}
	rel, err := filepath.Rel(dataDir, destination)
	if err != nil {
		return err
	}
	if rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return errors.New("backup output must be outside data_dir to avoid backing up its own archive")
	}
	f, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		_ = f.Close()
		if !ok {
			_ = os.Remove(destination)
		}
	}()
	snap := filepath.Join(dataDir, "backup-"+fmt.Sprint(time.Now().UnixNano())+".db")
	if err = db.Backup(snap); err != nil {
		return err
	}
	defer os.Remove(snap)
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	add := func(src, name string) error {
		st, err := os.Lstat(src)
		if err != nil {
			return err
		}
		if !st.Mode().IsRegular() {
			return errors.New("backup sources must be regular non-symlink files")
		}
		in, err := os.Open(src)
		if err != nil {
			return err
		}
		defer in.Close()
		opened, err := in.Stat()
		if err != nil || !os.SameFile(st, opened) {
			return errors.New("backup source changed while opening")
		}
		if err = tw.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: st.Size(), ModTime: st.ModTime()}); err != nil {
			return err
		}
		_, err = io.CopyN(tw, in, st.Size())
		return err
	}
	for _, item := range [][2]string{{snap, "data/cloudssh.db"}, {c.MasterKey, "secrets/master.key"}, {cfgPath, "config/config.json"}} {
		if err = add(item[0], item[1]); err != nil {
			return err
		}
	}
	err = filepath.WalkDir(filepath.Join(dataDir, "logs"), func(name string, entry os.DirEntry, walkErr error) error {
		if os.IsNotExist(walkErr) {
			return nil
		}
		if walkErr != nil {
			return walkErr
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return errors.New("symlink in logs; backup rejected")
		}
		if entry.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(dataDir, name)
		if err != nil {
			return err
		}
		return add(name, "data/"+filepath.ToSlash(rel))
	})
	if err != nil {
		return err
	}
	if err = tw.Close(); err != nil {
		return err
	}
	if err = gz.Close(); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = syncDirectory(filepath.Dir(destination)); err != nil {
		return err
	}
	ok = true
	fmt.Println("backup created:", destination, "(contains master key; protect this archive)")
	return nil
}

func verifyRestoredDatabase(database, keyfile string) error {
	key, err := vault.Load(keyfile, false)
	if err != nil {
		return err
	}
	u := url.URL{Scheme: "file", Path: database, RawQuery: "mode=ro&immutable=1"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	var integrity string
	if err = db.QueryRow("PRAGMA quick_check").Scan(&integrity); err != nil {
		return err
	}
	if integrity != "ok" {
		return errors.New("restored database failed integrity check")
	}
	rows, err := db.Query("SELECT id,value FROM kv WHERE kind='hosts'")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var raw []byte
		if err = rows.Scan(&id, &raw); err != nil {
			return err
		}
		var h service.Host
		if err = json.Unmarshal(raw, &h); err != nil || h.ID != id {
			return errors.New("invalid host record in restored database")
		}
		if h.Encrypted != "" {
			plain, err := key.Open(h.ID, h.Encrypted)
			if err != nil {
				return errors.New("backup master key does not decrypt all stored host credentials")
			}
			for i := range plain {
				plain[i] = 0
			}
		}
	}
	return rows.Err()
}

func restore(c config.Config, archive string) (resultErr error) {
	if archive == "" {
		return errors.New("-archive required")
	}
	if err := noSymlinkDirectory(c.DataDir); err != nil {
		return err
	}
	if err := noSymlinkDirectory(filepath.Dir(c.MasterKey)); err != nil {
		return err
	}
	if _, err := os.Lstat(c.MasterKey); err == nil || !os.IsNotExist(err) {
		return errors.New("restore requires an absent master key; preserve existing key first")
	}
	unlock, err := lockData(c)
	if err != nil {
		return err
	}
	defer unlock()
	entries, err := os.ReadDir(c.DataDir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Name() != "service.lock" {
			return errors.New("restore requires empty/new data_dir except service.lock; move existing data first")
		}
	}
	stage, err := os.MkdirTemp(c.DataDir, ".restore-stage-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	f, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	seen := make(map[string]bool)
	var total int64
	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if header.Typeflag != tar.TypeReg || header.Size < 0 || header.Size > 8<<30 || len(header.Name) > 4096 || strings.Contains(header.Name, "\\") || path.Clean(header.Name) != header.Name || strings.HasPrefix(header.Name, "/") || seen[header.Name] {
			return errors.New("invalid, duplicate or non-regular backup member")
		}
		seen[header.Name] = true
		total += header.Size
		if total > 16<<30 || len(seen) > 10000 {
			return errors.New("backup exceeds restore quota")
		}
		var destination string
		switch {
		case header.Name == "secrets/master.key":
			if header.Size != 32 {
				return errors.New("invalid backup master key size")
			}
			destination = filepath.Join(stage, "master.key")
		case header.Name == "data/cloudssh.db":
			destination = filepath.Join(stage, "cloudssh.db")
		case strings.HasPrefix(header.Name, "data/logs/"):
			destination = filepath.Join(stage, strings.TrimPrefix(header.Name, "data/"))
		case header.Name == "config/config.json":
			if header.Size > 1<<20 {
				return errors.New("backup config exceeds quota")
			}
			if _, err = io.CopyN(io.Discard, tr, header.Size); err != nil {
				return err
			}
			continue
		default:
			return errors.New("unexpected backup member")
		}
		if err = os.MkdirAll(filepath.Dir(destination), 0700); err != nil {
			return err
		}
		out, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		_, copyErr := io.CopyN(out, tr, header.Size)
		if copyErr == nil {
			copyErr = out.Sync()
		}
		closeErr := out.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
	}
	// Consume the gzip trailer so CRC/truncation errors cannot be mistaken for
	// a complete tar archive. Extra payloads are refused with bounded memory.
	tail, err := io.ReadAll(io.LimitReader(gz, (64<<10)+1))
	if err != nil {
		return err
	}
	if len(tail) > 64<<10 {
		return errors.New("excess trailing archive content")
	}
	for _, b := range tail {
		if b != 0 {
			return errors.New("unexpected trailing archive content")
		}
	}
	if !seen["data/cloudssh.db"] || !seen["secrets/master.key"] {
		return errors.New("incomplete backup: database and master key are required")
	}
	if err = verifyRestoredDatabase(filepath.Join(stage, "cloudssh.db"), filepath.Join(stage, "master.key")); err != nil {
		return err
	}
	if err = os.MkdirAll(filepath.Dir(c.MasterKey), 0700); err != nil {
		return err
	}
	keyBytes, err := os.ReadFile(filepath.Join(stage, "master.key"))
	if err != nil {
		return err
	}
	keyStage, err := os.CreateTemp(filepath.Dir(c.MasterKey), ".restore-key-")
	if err != nil {
		return err
	}
	keyStageName := keyStage.Name()
	defer os.Remove(keyStageName)
	if _, err = keyStage.Write(keyBytes); err == nil {
		err = keyStage.Sync()
	}
	for i := range keyBytes {
		keyBytes[i] = 0
	}
	closeErr := keyStage.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	marker := filepath.Join(c.DataDir, ".restore-in-progress")
	if err = writeExclusiveSync(marker, []byte("Offline restore was interrupted. Preserve this directory and key; restore the original backup into new empty paths before starting.\n")); err != nil {
		return err
	}
	if err = syncDirectory(c.DataDir); err != nil {
		return err
	}
	committedDB, committedKey, committedLogs := false, false, false
	defer func() {
		if resultErr != nil {
			if committedLogs {
				_ = os.RemoveAll(filepath.Join(c.DataDir, "logs"))
			}
			if committedDB {
				_ = os.Remove(filepath.Join(c.DataDir, "cloudssh.db"))
			}
			if committedKey {
				_ = os.Remove(c.MasterKey)
			}
			_ = os.Remove(marker)
			_ = syncDirectory(c.DataDir)
			_ = syncDirectory(filepath.Dir(c.MasterKey))
		}
	}()
	// Link creates without replacing anything, and both staging files are on
	// their destination filesystem. A crash leaves a startup-blocking marker.
	if err = os.Link(filepath.Join(stage, "cloudssh.db"), filepath.Join(c.DataDir, "cloudssh.db")); err != nil {
		return err
	}
	committedDB = true
	if err = os.Link(keyStageName, c.MasterKey); err != nil {
		return err
	}
	committedKey = true
	if _, err = os.Stat(filepath.Join(stage, "logs")); err == nil {
		if err = os.Rename(filepath.Join(stage, "logs"), filepath.Join(c.DataDir, "logs")); err != nil {
			return err
		}
		committedLogs = true
	} else if !os.IsNotExist(err) {
		return err
	}
	if err = syncDirectory(c.DataDir); err != nil {
		return err
	}
	if err = syncDirectory(filepath.Dir(c.MasterKey)); err != nil {
		return err
	}
	if err = os.Remove(marker); err != nil {
		return err
	}
	if err = syncDirectory(c.DataDir); err != nil {
		return err
	}
	fmt.Println("validated database, credentials and logs restored; current configuration retained")
	return nil
}

func rotate(c config.Config, db *store.Store, recover bool) error {
	if err := noSymlinkDirectory(filepath.Dir(c.MasterKey)); err != nil {
		return err
	}
	rows, err := db.List("hosts")
	if err != nil {
		return err
	}
	next, marker := c.MasterKey+".next", c.MasterKey+".rotation"
	if recover {
		if st, err := os.Lstat(marker); err != nil || !st.Mode().IsRegular() {
			return errors.New("no regular interrupted rotation marker")
		}
		for _, candidate := range []string{c.MasterKey, next} {
			v, err := vault.Load(candidate, false)
			if err != nil {
				continue
			}
			valid := true
			for _, data := range rows {
				var h service.Host
				if err = json.Unmarshal(data, &h); err != nil || h.ID == "" {
					return errors.New("invalid host metadata; cannot validate key recovery")
				}
				if h.Encrypted != "" {
					plain, err := v.Open(h.ID, h.Encrypted)
					if err != nil {
						valid = false
						break
					}
					for i := range plain {
						plain[i] = 0
					}
				}
			}
			if valid {
				if candidate != c.MasterKey {
					if err = os.Rename(next, c.MasterKey); err != nil {
						return err
					}
				}
				if err = syncDirectory(filepath.Dir(c.MasterKey)); err != nil {
					return err
				}
				if err = os.Remove(marker); err != nil {
					return err
				}
				if err = os.Remove(next); err != nil && !os.IsNotExist(err) {
					return err
				}
				if err = syncDirectory(filepath.Dir(c.MasterKey)); err != nil {
					return err
				}
				fmt.Println("key rotation recovery complete")
				return nil
			}
		}
		return errors.New("neither current nor staged key decrypts all records; restore the protected pre-rotation backup")
	}
	if _, err = os.Lstat(marker); err == nil || !os.IsNotExist(err) {
		return errors.New("rotation is interrupted or marker inaccessible; use -recover")
	}
	old, err := vault.Load(c.MasterKey, false)
	if err != nil {
		return err
	}
	key := make([]byte, 32)
	if _, err = rand.Read(key); err != nil {
		return err
	}
	defer func() {
		for i := range key {
			key[i] = 0
		}
	}()
	v, err := vault.New(key)
	if err != nil {
		return err
	}
	updates := map[string][]byte{}
	for _, data := range rows {
		var h service.Host
		if err = json.Unmarshal(data, &h); err != nil || h.ID == "" {
			return errors.New("invalid host metadata; key rotation aborted")
		}
		if h.Encrypted != "" {
			plain, err := old.Open(h.ID, h.Encrypted)
			if err != nil {
				return err
			}
			h.Encrypted, err = v.Seal(h.ID, plain)
			for i := range plain {
				plain[i] = 0
			}
			if err != nil {
				return err
			}
		}
		updates[h.ID], err = json.Marshal(h)
		if err != nil {
			return err
		}
	}
	if err = writeExclusiveSync(next, key); err != nil {
		return err
	}
	if err = writeExclusiveSync(marker, []byte("If interrupted: stop service; cloudssh rotate-key -config <path> -recover\n")); err != nil {
		return err
	}
	// Both staged key and marker, including their directory entries, must be
	// durable before SQLite can commit ciphertext encrypted with the new key.
	if err = syncDirectory(filepath.Dir(c.MasterKey)); err != nil {
		return err
	}
	if err = db.ReplaceEncrypted("hosts", updates); err != nil {
		return err
	}
	if err = os.Rename(next, c.MasterKey); err != nil {
		return err
	}
	if err = syncDirectory(filepath.Dir(c.MasterKey)); err != nil {
		return err
	}
	if err = os.Remove(marker); err != nil {
		return err
	}
	if err = syncDirectory(filepath.Dir(c.MasterKey)); err != nil {
		return err
	}
	fmt.Println("credentials re-encrypted with a new master key; create a fresh protected backup")
	return nil
}
