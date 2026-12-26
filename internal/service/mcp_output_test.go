package service

import (
	"cloudssh/internal/sshcore"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestMCPOutputPagingAndReplay(t *testing.T) {
	e := newTestEnv(t)
	e.trust(t)
	m := e.mcp(t, e.token(t, []string{"exec", "jobs"}, []string{e.host.ID}))
	args := map[string]any{"host_id": e.host.ID, "command": "printf 'AB中文C🙂'; printf '错误!' >&2; exit 7", "limit": 4, "wait_ms": 5000, "idempotency_key": "unicode-pages"}
	first := call(t, m, "exec", args, false)
	if first["exit_code"] != float64(7) || first["stdout"] != "AB" || first["stderr"] != "错" {
		t.Fatalf("page one: %#v", first)
	}
	if first["deduplicated"] != false || first["stdout_truncated"] != true || first["stderr_truncated"] != true {
		t.Fatalf("missing per-stream state: %v", first)
	}
	for stream, want := range map[string]string{"stdout": "AB中文C🙂", "stderr": "错误!"} {
		got := first[stream].(string)
		for range 12 {
			page := call(t, m, "jobs", map[string]any{"action": "read", "stream": stream, "cursor": len(got), "limit": 4, "job_id": first["job_id"]}, false)
			got += page["text"].(string)
			if page["next_cursor"] != float64(len(got)) {
				t.Fatalf("cursor drift: %v", page)
			}
			if page["truncated"] == false {
				break
			}
		}
		if got != want {
			t.Fatalf("got %q want %q", got, want)
		}
	}
	again := call(t, m, "exec", args, false)
	if again["job_id"] != first["job_id"] || again["deduplicated"] != true {
		t.Fatalf("unexpected replay: %#v", again)
	}
	tail := call(t, m, "jobs", map[string]any{"action": "read", "stream": "stderr", "tail": true, "limit": 3, "job_id": first["job_id"]}, false)
	if tail["text"] != "!" || tail["next_cursor"] != float64(len("错误!")) {
		t.Fatalf("tail: %v", tail)
	}
}

func TestMCPExecShowsGatewayFailure(t *testing.T) {
	e := newTestEnv(t)
	m := e.mcp(t, e.token(t, []string{"exec", "jobs"}, []string{e.host.ID}))
	res := call(t, m, "exec", map[string]any{"host_id": e.host.ID, "command": "printf unused", "wait_ms": 5000}, false)
	if res["state"] != "failed" || res["job_id"] == nil || res["job_error"] == nil || strings.TrimSpace(res["job_error"].(string)) == "" {
		t.Fatalf("lost failure context: %v", res)
	}
}

func TestMCPFileUTF8AndBinaryPages(t *testing.T) {
	e := newTestEnv(t)
	e.trust(t)
	m := e.mcp(t, e.token(t, []string{"files:read"}, []string{e.host.ID}))
	path := filepath.Join(e.target.Root, "page")
	if err := os.WriteFile(path, []byte("AB中文!"), 0600); err != nil {
		t.Fatal(err)
	}
	got := ""
	version := ""
	for range 4 {
		page := call(t, m, "fs_read", map[string]any{"host_id": e.host.ID, "path": path, "offset": len(got), "limit": 4}, false)
		if page["encoding"] != "utf-8" || (version != "" && version != page["version"]) {
			t.Fatal(page)
		}
		version = page["version"].(string)
		got += page["text"].(string)
		if page["next_cursor"] != float64(len(got)) {
			t.Fatal(page)
		}
		if page["truncated"] == false {
			break
		}
	}
	if got != "AB中文!" {
		t.Fatal(got)
	}
	if err := os.WriteFile(path, []byte{0, 1, 2, 255, 0}, 0600); err != nil {
		t.Fatal(err)
	}
	b := call(t, m, "fs_read", map[string]any{"host_id": e.host.ID, "path": path, "limit": 4}, false)
	if b["encoding"] != "binary" || b["data_base64"] != "AAEC/w==" || b["next_cursor"] != float64(4) {
		t.Fatal(b)
	}
}

func TestMCPListFiltersAndShellOutput(t *testing.T) {
	e := newTestEnv(t)
	e.trust(t)
	m := e.mcp(t, e.token(t, []string{"shell", "exec", "jobs"}, []string{e.host.ID}))
	for _, cmd := range []string{"true", "exit 2"} {
		call(t, m, "exec", map[string]any{"host_id": e.host.ID, "command": cmd, "wait_ms": 3000}, false)
	}
	sh := call(t, m, "shell_open", map[string]any{"host_id": e.host.ID}, false)
	sid := sh["session_id"].(string)
	call(t, m, "shell_write", map[string]any{"session_id": sid, "text": "printf '回显成功\\n'\n"}, false)
	var text strings.Builder
	for range 60 {
		page := call(t, m, "shell_read", map[string]any{"session_id": sid, "cursor": text.Len(), "limit": 5, "wait_ms": 200}, false)
		text.WriteString(page["text"].(string))
		if page["next_cursor"] != float64(text.Len()) || strings.Contains(text.String(), "�") {
			t.Fatalf("PTY: %v", page)
		}
		if strings.Contains(text.String(), "回显成功") {
			break
		}
	}
	if !strings.Contains(text.String(), "回显成功") {
		t.Fatalf("missing output: %q", text.String())
	}
	for _, tc := range []struct{ name, state string }{{"jobs", "failed"}, {"shell_control", "connected"}} {
		for _, host := range []string{e.host.ID, "unrelated"} {
			page := call(t, m, tc.name, map[string]any{"action": "list", "host_id": host, "state": tc.state, "limit": 1}, false)
			want := float64(0)
			if host == e.host.ID {
				want = 1
			}
			if page["total"] != want || page["next_cursor"] != want || page["truncated"] != false {
				t.Fatal(page)
			}
		}
	}
	call(t, m, "shell_control", map[string]any{"action": "close", "session_id": sid}, false)
}

func TestUTF8IncrementalWindows(t *testing.T) {
	text := "汉a🙂えé中文🌍"
	for size := 1; size <= len(text); size++ {
		for packet := 1; packet <= len(text); packet++ {
			pos := 0
			for sent := packet; sent < len(text)+packet; sent += packet {
				end := min(len(text), sent)
				for pos < end {
					n := min(end, pos+max(size, utf8.UTFMax))
					r := sshcore.ReadResult{Cursor: int64(pos), EndCursor: int64(end), NextCursor: int64(n), Data: []byte(text[pos:n]), State: "running"}
					textPage(&r, size, false)
					if r.NextCursor == int64(pos) && r.UTF8Pending && !utf8.FullRuneInString(text[pos:end]) {
						break
					}
					if r.NextCursor <= int64(pos) || r.Text != text[pos:r.NextCursor] || !utf8.ValidString(r.Text) {
						t.Fatalf("size=%d packet=%d pos=%d: %+v", size, packet, pos, r)
					}
					pos = int(r.NextCursor)
				}
			}
			if pos != len(text) {
				t.Fatal(size, packet, pos)
			}
		}
	}
}

func TestMCPPartialCharacterLongPoll(t *testing.T) {
	calls := 0
	read := func(c int64, n int, w time.Duration) (sshcore.ReadResult, error) {
		calls++
		payload := "中"
		if calls == 1 {
			payload = payload[:1]
		}
		if calls == 2 && c != 1 {
			t.Fatalf("waiting at %d", c)
		}
		if calls > 3 {
			t.Fatal("poll loop")
		}
		return sshcore.ReadResult{Data: []byte(payload[c:]), Cursor: c, NextCursor: int64(len(payload)), EndCursor: int64(len(payload)), State: "running"}, nil
	}
	r, err := readTextWindow(Input{Limit: 4, WaitMS: 1500}, read)
	if err != nil || r.Text != "中" || r.NextCursor != 3 || calls != 3 {
		t.Fatal(r, err, calls)
	}
}
