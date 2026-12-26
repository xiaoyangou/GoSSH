package sshcore

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"cloudssh/internal/testssh"
)

func TestHistoricalSessionsDoNotUseLiveSlots(t *testing.T) {
	target := newTarget(t, testssh.Options{})
	hosts := &hostMap{hosts: map[string]Host{"h": hostFor("h", target)}}
	st := newStore()
	var tm string
	for _, state := range []string{"closed", "exited", "failed", "lost", "unknown", "recoverable", "connected", "connected"} {
		id := randomID()
		if state == "recoverable" {
			tm = id
		}
		if err := st.Put("shells", id, ShellInfo{ID: id, State: state, HostID: "h", Owner: "web:stale", Tmux: state == "recoverable"}); err != nil {
			t.Fatal(err)
		}
	}
	cfg := Config{DataDir: t.TempDir(), MaxSessions: 1}
	m, err := New(cfg, hosts.get, st)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if len(m.Shells()) != 8 || m.Stats()["shells"] != 0 {
		t.Fatal("history was hidden or counted as an active PTY")
	}
	states := map[string]int{}
	for _, v := range m.Shells() {
		states[v.State]++
		if v.Owner != "" {
			t.Fatal("old lease survived restart")
		}
		if _, e := os.Stat(filepath.Join(cfg.DataDir, "shells", v.ID)); !os.IsNotExist(e) {
			t.Fatal("restoration recreated missing history")
		}
	}
	if states["lost"] != 3 || states["recoverable"] != 1 || states["unknown"] != 1 || states["closed"] != 1 || states["exited"] != 1 || states["failed"] != 1 {
		t.Fatal(states)
	}
	ctx := context.Background()
	opt := ShellOptions{HostID: "h", Owner: "web"}
	sh, err := m.OpenShell(ctx, opt)
	if err != nil {
		t.Fatal(err)
	}
	if m.Stats()["shells"] != 1 || m.Stats()["shell_records"] != 9 {
		t.Fatal(m.Stats())
	}
	_, err = m.OpenShell(ctx, opt)
	expectCode(t, err, "RESOURCE_LIMIT")
	_, err = m.OpenShell(ctx, ShellOptions{SessionID: tm, Owner: "web"})
	expectCode(t, err, "RESOURCE_LIMIT")
	if _, err = m.OpenShell(ctx, ShellOptions{SessionID: sh.ID, Owner: "web"}); err != nil {
		t.Fatal(err)
	}
	if err = m.WriteShell(sh.ID, "web", "printf 'session-end-test\\n'; exit 0\n"); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for m.Stats()["shells"] != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	row, err := m.Shell(sh.ID)
	if err != nil || row.State != "exited" || row.Cursor == 0 {
		t.Fatalf("exit metadata missing: %+v, %v", row, err)
	}
	if _, err = m.OpenShell(ctx, opt); err != nil {
		t.Fatal(err)
	}
	if err = m.Close(); err != nil {
		t.Fatal(err)
	}
	next, err := New(cfg, hosts.get, st)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	r, err := next.ReadShell(ctx, sh.ID, 0, 32768, 0)
	if err != nil || r.State != "exited" || !bytes.Contains(r.Data, []byte("session-end-test")) {
		t.Fatalf("restart lost PTY history: %v %v", r.State, err)
	}
}

func TestHistoryAdmissionCapDoesNotTrimExistingDatabase(t *testing.T) {
	st := newStore()
	for i := 0; i < 1025; i++ {
		id := fmt.Sprintf("%032x", i)
		if err := st.Put("shells", id, ShellInfo{ID: id, State: "closed"}); err != nil {
			t.Fatal(err)
		}
		if i < 129 {
			if err := st.Put("jobs", id, JobInfo{ID: id, State: "unknown"}); err != nil {
				t.Fatal(err)
			}
		}
	}
	hosts := &hostMap{}
	m, err := New(Config{DataDir: t.TempDir()}, hosts.get, st)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if len(m.Shells()) != 1025 || len(m.Jobs()) != 129 {
		t.Fatal(m.Stats())
	}
	_, err = m.OpenShell(context.Background(), ShellOptions{HostID: "h", Owner: "web"})
	expectCode(t, err, "RESOURCE_LIMIT")
	job, err := m.StartExec(context.Background(), ExecOptions{HostID: "h", Owner: "web", Command: "true"})
	if err != nil {
		t.Fatalf("129 unknown records blocked new work: %v", err)
	}
	// The absent host fails after admission. Keep every historical record.
	finished, err := m.WaitJob(context.Background(), job.ID, time.Second)
	if err != nil || finished.State != "failed" || len(m.Jobs()) != 130 || m.Stats()["jobs_outstanding"] != 0 {
		t.Fatal(finished, err, m.Stats())
	}
	for _, s := range m.shells {
		if s.log.current != nil || s.log.ring != nil {
			t.Fatal("cold record opened a writer or memory buffer")
		}
	}
}

func TestDiskHistoryCoolsAndResumes(t *testing.T) {
	dir := t.TempDir()
	l, err := newStreamLog(dir, 4096, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for _, p := range []string{"one", "two"} {
		if _, err = l.Write([]byte(p)); err != nil {
			t.Fatal(err)
		}
		l.cool()
		if l.ring != nil || l.current != nil {
			t.Fatal("idle history holds live resources")
		}
	}
	r, err := l.read(context.Background(), 0, 65536, 0)
	if err != nil || string(r.Data) != "onetwo" {
		t.Fatalf("history mismatch %+v %v", r, err)
	}
	mem, err := newStreamLog("", 4096, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer mem.Close()
	mem.Write([]byte("memory"))
	mem.cool()
	r, err = mem.read(context.Background(), 0, 16, 0)
	if err != nil || string(r.Data) != "memory" {
		t.Fatal("in-memory output lost on idle")
	}
}

func TestRotatedJobAndMissingHistoryRemainDistinguishable(t *testing.T) {
	cfg := Config{DataDir: t.TempDir(), JobHistoryBytes: 4096}
	st := newStore()
	good, bad, missing := randomID(), randomID(), randomID()
	for _, id := range []string{good, bad, missing} {
		start := int64(4096)
		if id == bad {
			start = 0
		}
		if id != missing {
			dir := filepath.Join(cfg.DataDir, "jobs", id, "stdout")
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%020d.log", 4096)), []byte("tail"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.MkdirAll(filepath.Join(cfg.DataDir, "jobs", id, "stderr"), 0700); err != nil {
			t.Fatal(err)
		}
		if err := st.Put("jobs", id, JobInfo{ID: id, State: "succeeded", StdoutStart: start, StdoutCursor: 4100}); err != nil {
			t.Fatal(err)
		}
	}
	hosts := &hostMap{}
	for i := 0; i < 2; i++ {
		m, err := New(cfg, hosts.get, st)
		if err != nil {
			t.Fatal(err)
		}
		for _, j := range m.Jobs() {
			if j.ID == good && (j.StdoutStart != 4096 || j.StdoutCursor != 4100 || j.StdoutLogError != "") {
				t.Fatalf("good rotation: %+v", j)
			}
			if j.ID != good && j.StdoutLogError == "" {
				t.Fatal("missing output looked complete")
			}
		}
		r, err := m.ReadJob(context.Background(), good, "stdout", 0, 8192, 0)
		if err != nil || !r.Gap || !bytes.Equal(r.Data, []byte("tail")) {
			t.Fatalf("rotation read: %+v %v", r, err)
		}
		m.Close()
	}
}

func TestUnverifiedRemoteCloseIsNotArchivable(t *testing.T) {
	st := newStore()
	id := randomID()
	cfg := Config{DataDir: t.TempDir()}
	hosts := &hostMap{}
	if err := st.Put("shells", id, ShellInfo{ID: id, HostID: "unavailable", State: "recoverable", Tmux: true, TmuxName: "cloudssh_" + id}); err != nil {
		t.Fatal(err)
	}
	m, err := New(cfg, hosts.get, st)
	if err != nil {
		t.Fatal(err)
	}
	s, err := m.ControlShell(context.Background(), id, "web", "close", 0, 0)
	expectCode(t, err, "REMOTE_CLOSE_UNVERIFIED")
	if s.State != "recoverable" {
		t.Fatal(s.State)
	}
	expectCode(t, m.DeleteShell(id), "BUSY")
	m.Close()
	again, err := New(cfg, hosts.get, st)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	s, err = again.Shell(id)
	if err != nil || s.State != "recoverable" {
		t.Fatal(s.State, err)
	}
}
