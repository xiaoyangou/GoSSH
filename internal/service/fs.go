package service

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"cloudssh/internal/transfer"
)

type FSInput struct {
	HostID          string `json:"host_id"`
	Path            string `json:"path"`
	Offset          int64  `json:"offset,omitempty"`
	Limit           int    `json:"limit,omitempty"`
	Text            string `json:"text,omitempty"`
	DataBase64      string `json:"data_base64,omitempty"`
	ExpectedVersion string `json:"expected_version,omitempty"`
	Action          string `json:"action,omitempty"`
	Target          string `json:"target,omitempty"`
	Mode            string `json:"mode,omitempty"`
	Hidden          bool   `json:"hidden,omitempty"`
	Search          string `json:"search,omitempty"`
	Append          bool   `json:"append,omitempty"`
	CreateOnly      bool   `json:"create_only,omitempty"`
	Old             string `json:"old,omitempty"`
	New             string `json:"new,omitempty"`
	Count           int    `json:"count,omitempty"`
}
type FileEntry struct {
	Name    string `json:"name"`
	Size    int64  `json:"size"`
	Mode    string `json:"mode"`
	Mtime   int64  `json:"mtime"`
	IsDir   bool   `json:"is_dir"`
	Symlink bool   `json:"symlink"`
}

func (a *App) FSList(ctx context.Context, in FSInput) (any, error) {
	if _, e := checked(ctx, "files:read", in.HostID); e != nil {
		return nil, e
	}
	if in.Path == "" {
		in.Path = "."
	}
	if !path.IsAbs(in.Path) && in.Path != "." {
		return nil, errors.New("absolute directory path required")
	}
	if in.Offset < 0 || in.Offset > 1e7 {
		return nil, errors.New("invalid directory cursor")
	}
	limit := in.Limit
	if limit < 1 || limit > 500 {
		limit = 200
	}
	c, done, e := a.SSH.SFTP(ctx, in.HostID)
	if e != nil {
		return nil, e
	}
	defer done()
	resolved, e := c.RealPath(in.Path)
	if e != nil {
		return nil, e
	}
	entries, more, e := c.ReadDirPage(ctx, resolved, int(in.Offset), limit)
	if e != nil {
		return nil, e
	}
	out := []FileEntry{}
	for _, i := range entries {
		if !in.Hidden && strings.HasPrefix(i.Name(), ".") {
			continue
		}
		if in.Search != "" && !strings.Contains(strings.ToLower(i.Name()), strings.ToLower(in.Search)) {
			continue
		}
		out = append(out, FileEntry{i.Name(), i.Size(), fmt.Sprintf("%04o", i.Mode().Perm()), i.ModTime().UnixMilli(), i.IsDir(), i.Mode()&os.ModeSymlink != 0})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsDir != out[j].IsDir {
			return out[i].IsDir
		}
		return out[i].Name < out[j].Name
	})
	return map[string]any{"entries": out, "path": resolved, "next_cursor": in.Offset + int64(len(entries)), "truncated": more, "page_order": "remote enumeration; displayed page sorted"}, nil
}
func digest(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
func (a *App) FSRead(ctx context.Context, in FSInput, web bool) (map[string]any, error) {
	if _, e := checked(ctx, "files:read", in.HostID); e != nil {
		return nil, e
	}
	if e := transfer.ValidatePath(in.Path); e != nil {
		return nil, e
	}
	if in.Offset < 0 {
		return nil, errors.New("offset must be nonnegative")
	}
	max := 32 << 10
	if web {
		max = 2 << 20
	}
	if in.Limit < 1 || in.Limit > max {
		in.Limit = max
	}
	c, done, e := a.SSH.SFTP(ctx, in.HostID)
	if e != nil {
		return nil, e
	}
	defer done()
	f, e := c.Open(in.Path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	stop := context.AfterFunc(ctx, func() { _ = f.Close() })
	defer stop()
	st, e := f.Stat()
	if e != nil {
		return nil, e
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("read requires regular file")
	}
	if _, e = f.Seek(in.Offset, io.SeekStart); e != nil {
		return nil, e
	}
	b, e := io.ReadAll(io.LimitReader(f, int64(in.Limit)))
	if e != nil {
		return nil, e
	}
	// A page cut inside a UTF-8 character is not a binary file. Shorten
	// only a valid, nonempty prefix; arbitrary bytes still round-trip via base64.
	if !web && in.Offset+int64(len(b)) < st.Size() && !utf8.Valid(b) && !strings.ContainsRune(string(b), 0) {
		for i := len(b) - 1; i > 0 && len(b)-i < utf8.UTFMax; i-- {
			if !utf8.RuneStart(b[i]) {
				continue
			}
			if !utf8.FullRune(b[i:]) && utf8.Valid(b[:i]) {
				b = b[:i]
			}
			break
		}
	}
	version := transfer.Version(st)
	if in.Offset == 0 && int64(len(b)) == st.Size() {
		version = "sha256:" + digest(b)
	} else if st.Size() <= 2<<20 {
		sum, e := transfer.HashFile(ctx, c, in.Path)
		if e != nil {
			return nil, e
		}
		version = "sha256:" + sum
	}
	out := map[string]any{"text": string(b), "size": st.Size(), "offset": in.Offset, "next_cursor": in.Offset + int64(len(b)), "truncated": in.Offset+int64(len(b)) < st.Size(), "version": version, "mode": fmt.Sprintf("%04o", st.Mode().Perm()), "encoding": "utf-8"}
	if !utf8.Valid(b) || strings.ContainsRune(string(b), 0) {
		out["text"] = ""
		out["encoding"] = "binary"
		out["data_base64"] = base64.StdEncoding.EncodeToString(b)
	}
	return out, nil
}
func (a *App) FSWrite(ctx context.Context, in FSInput) (any, error) {
	p, e := checked(ctx, "files:write", in.HostID)
	if e != nil {
		return nil, e
	}
	if e = transfer.ValidatePath(in.Path); e != nil {
		return nil, e
	}
	b := []byte(in.Text)
	if in.DataBase64 != "" {
		b, e = base64.StdEncoding.DecodeString(in.DataBase64)
		if e != nil {
			return nil, e
		}
	}
	if len(b) > 2<<20 {
		return nil, errors.New("editor write limited to 2 MiB; use the HTTPS data channel")
	}
	key := in.HostID + ":" + path.Clean(in.Path)
	sum := sha256.Sum256([]byte(key))
	lock := &a.fsLocks[int(sum[0])%len(a.fsLocks)]
	lock.Lock()
	defer lock.Unlock()
	c, done, e := a.SSH.SFTP(ctx, in.HostID)
	if e != nil {
		return nil, e
	}
	defer done()
	old, e := c.Stat(in.Path)
	exists := e == nil
	if e != nil && !os.IsNotExist(e) {
		return nil, e
	}
	mode := os.FileMode(0600)
	if exists {
		if !old.Mode().IsRegular() {
			return nil, errors.New("destination is not a regular file")
		}
		mode = old.Mode().Perm()
		if in.CreateOnly {
			return nil, errors.New("destination already exists")
		}
		if in.ExpectedVersion == "" {
			return nil, &transfer.Error{Code: "VERSION_REQUIRED", Message: "read the file and supply expected_version before replacing"}
		}
		version := transfer.Version(old)
		if strings.HasPrefix(in.ExpectedVersion, "sha256:") {
			if old.Size() > 2<<20 {
				return nil, errors.New("file exceeds editor limit")
			}
			s, e := transfer.HashFile(ctx, c, in.Path)
			if e != nil {
				return nil, e
			}
			version = "sha256:" + s
		}
		if version != in.ExpectedVersion {
			return nil, &transfer.Error{Code: "CONFLICT", Message: "remote file changed; reload before saving"}
		}
		if in.Append {
			f, e := c.Open(in.Path)
			if e != nil {
				return nil, e
			}
			prev, e := io.ReadAll(io.LimitReader(f, (2<<20)+1))
			f.Close()
			if e != nil {
				return nil, e
			}
			if len(prev)+len(b) > 2<<20 {
				return nil, errors.New("appended file exceeds editor limit")
			}
			b = append(prev, b...)
		}
	} else if in.ExpectedVersion != "" && in.ExpectedVersion != "absent" {
		return nil, &transfer.Error{Code: "CONFLICT", Message: "remote file was deleted"}
	}
	tmp := path.Join(path.Dir(in.Path), ".cloudssh-editor-"+newID())
	f, e := c.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if e != nil {
		return nil, e
	}
	committed := false
	defer func() {
		_ = f.Close()
		if !committed {
			_ = c.Remove(tmp)
		}
	}()
	if e = f.Chmod(mode); e != nil {
		return nil, e
	}
	if _, e = f.Write(b); e != nil {
		return nil, e
	}
	if _, ok := c.HasExtension("fsync@openssh.com"); ok {
		if e = f.Sync(); e != nil {
			return nil, e
		}
	}
	if e = f.Close(); e != nil {
		return nil, e
	}
	target, e := transfer.HashFile(ctx, c, tmp)
	if e != nil {
		return nil, e
	}
	if target != digest(b) {
		return nil, errors.New("target checksum mismatch")
	}
	if e = ctx.Err(); e != nil {
		return nil, e
	}
	if exists {
		latest, err := c.Stat(in.Path)
		if err != nil {
			return nil, &transfer.Error{Code: "CONFLICT", Message: "remote destination changed during save"}
		}
		currentVersion := transfer.Version(latest)
		if strings.HasPrefix(in.ExpectedVersion, "sha256:") {
			sum, err := transfer.HashFile(ctx, c, in.Path)
			if err != nil {
				return nil, err
			}
			currentVersion = "sha256:" + sum
		}
		if currentVersion != in.ExpectedVersion {
			return nil, &transfer.Error{Code: "CONFLICT", Message: "remote file changed while preparing save; original preserved"}
		}
		if _, ok := c.HasExtension("posix-rename@openssh.com"); !ok {
			return nil, &transfer.Error{Code: "ATOMIC_RENAME_UNSUPPORTED", Message: "server lacks atomic replacement; original preserved"}
		}
		e = c.PosixRename(tmp, in.Path)
	} else {
		// Standard SSH_FXP_RENAME must not replace an existing target. This keeps
		// a file created by another writer during preparation intact.
		e = c.Rename(tmp, in.Path)
	}
	if e != nil {
		return nil, e
	}
	committed = true
	a.audit(p.ID, "fs.write", in.HostID, "succeeded")
	return map[string]any{"size": len(b), "sha256": target, "version": "sha256:" + target, "path": in.Path, "state": "succeeded"}, nil
}
func (a *App) FSPatch(ctx context.Context, in FSInput) (any, error) {
	if len(in.Old) > 2<<20 || len(in.New) > 2<<20 {
		return nil, errors.New("patch text exceeds 2 MiB")
	}
	if in.Old == "" {
		return nil, errors.New("old text must not be empty")
	}
	if _, e := checked(ctx, "files:write", in.HostID); e != nil {
		return nil, e
	}
	r, e := a.FSRead(ctx, FSInput{HostID: in.HostID, Path: in.Path, Limit: 2 << 20}, true)
	if e != nil {
		return nil, e
	}
	if r["truncated"].(bool) || r["encoding"] != "utf-8" {
		return nil, errors.New("patch requires UTF-8 text up to 2 MiB")
	}
	if in.ExpectedVersion != "" && in.ExpectedVersion != r["version"] {
		return nil, &transfer.Error{Code: "CONFLICT", Message: "remote version changed"}
	}
	s := r["text"].(string)
	want := in.Count
	if want == 0 {
		want = 1
	}
	if want < 1 || strings.Count(s, in.Old) != want {
		return nil, &transfer.Error{Code: "PATCH_NOT_EXACT", Message: "old text occurrence count must match count exactly"}
	}
	projected := int64(len(s)) + int64(want)*(int64(len(in.New))-int64(len(in.Old)))
	if projected < 0 || projected > 2<<20 {
		return nil, &transfer.Error{Code: "QUOTA_EXCEEDED", Message: "patched file would exceed 2 MiB; use a transfer or explicit remote command"}
	}
	in.Text = strings.ReplaceAll(s, in.Old, in.New)
	in.ExpectedVersion = r["version"].(string)
	in.Append = false
	in.DataBase64 = ""
	return a.FSWrite(ctx, in)
}
func (a *App) FSManage(ctx context.Context, in FSInput) (any, error) {
	scope := "files:write"
	if in.Action == "stat" || in.Action == "sha256" {
		scope = "files:read"
	}
	p, e := checked(ctx, scope, in.HostID)
	if e != nil {
		return nil, e
	}
	if e = transfer.ValidatePath(in.Path); e != nil {
		return nil, e
	}
	c, done, e := a.SSH.SFTP(ctx, in.HostID)
	if e != nil {
		return nil, e
	}
	defer done()
	switch in.Action {
	case "mkdir":
		e = c.Mkdir(in.Path)
	case "rename":
		if e = transfer.ValidatePath(in.Target); e == nil {
			if _, x := c.Lstat(in.Target); x == nil {
				return nil, errors.New("rename target exists")
			}
			e = c.Rename(in.Path, in.Target)
		}
	case "remove":
		i, x := c.Lstat(in.Path)
		if x != nil {
			return nil, x
		}
		if i.IsDir() {
			e = c.RemoveDirectory(in.Path)
		} else {
			e = c.Remove(in.Path)
		}
	case "chmod":
		v, x := strconv.ParseUint(in.Mode, 8, 12)
		if x != nil || v > 0777 {
			return nil, errors.New("mode must be octal 0000..0777")
		}
		e = c.Chmod(in.Path, os.FileMode(v))
	case "stat":
		i, x := c.Lstat(in.Path)
		if x != nil {
			return nil, x
		}
		return map[string]any{"path": in.Path, "size": i.Size(), "mode": fmt.Sprintf("%04o", i.Mode().Perm()), "is_dir": i.IsDir(), "mtime": i.ModTime().UnixMilli(), "version": transfer.Version(i)}, nil
	case "sha256":
		sum, x := transfer.HashFile(ctx, c, in.Path)
		return map[string]any{"path": in.Path, "sha256": sum}, x
	default:
		return nil, errors.New("unsupported file action")
	}
	if e != nil {
		return nil, e
	}
	a.audit(p.ID, "fs."+in.Action, in.HostID, "succeeded")
	return map[string]any{"state": "succeeded", "path": in.Path}, nil
}
