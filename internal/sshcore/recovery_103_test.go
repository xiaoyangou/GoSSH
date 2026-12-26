package sshcore

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestRecoverTunnelRulePreservingFields(t *testing.T) {
	s := newStore()
	id := randomID()
	if err := s.Put("tunnels", id, map[string]any{"state": "running", "id": id, "kind": "local", "extra": "preserved", "target": "localhost:4040"}); err != nil {
		t.Fatal(err)
	}
	m := newManager(t, &hostMap{hosts: map[string]Host{}}, s)
	if ts := m.Tunnels(); len(ts) != 1 || ts[0].State != "stopped" {
		t.Fatal(ts)
	}
	rows, _ := s.List("tunnels")
	var row map[string]any
	if json.Unmarshal(rows[0], &row) != nil || row["state"] != "stopped" || row["extra"] != "preserved" || row["target"] != "localhost:4040" {
		t.Fatal("rule was changed")
	}
}
func TestReplayFingerprintAfterRestart(t *testing.T) {
	cfg := Config{DataDir: t.TempDir()}
	hosts := &hostMap{hosts: map[string]Host{}}
	s := newStore()
	m, err := New(cfg, hosts.get, s)
	if err != nil {
		t.Fatal(err)
	}
	opt := ExecOptions{HostID: "missing", Owner: "client", Command: "printf synthetic-command", Stdin: "synthetic-input", Env: map[string]string{"FOO": "synthetic-value"}, Timeout: time.Second, IdempotencyKey: "unique-secret-1"}
	ctx := context.Background()
	j, err := m.StartExec(ctx, opt)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.WaitJob(ctx, j.ID, time.Second); err != nil {
		t.Fatal(err)
	}
	if err = m.Close(); err != nil {
		t.Fatal(err)
	}
	rows, _ := s.List("jobs")
	if strings.Contains(string(rows[0]), "synthetic-") || strings.Contains(string(rows[0]), opt.IdempotencyKey) {
		t.Fatal("input leaked into persistent metadata")
	}
	next, err := New(cfg, hosts.get, s)
	if err != nil {
		t.Fatal(err)
	}
	same, err := next.StartExec(ctx, opt)
	if err != nil || same.ID != j.ID || !same.Deduplicated {
		t.Fatal("restart lost key")
	}
	b, _ := json.Marshal(same)
	if strings.Contains(string(b), "request_mac") {
		t.Fatal("private fingerprint exposed")
	}
	for _, change := range []func(*ExecOptions){
		func(o *ExecOptions) { o.Command = "different" }, func(o *ExecOptions) { o.Stdin = "changed" }, func(o *ExecOptions) { o.Env = nil },
		func(o *ExecOptions) { o.Timeout++ }, func(o *ExecOptions) { o.Cwd = "/tmp" }, func(o *ExecOptions) { o.PreviousJobID = randomID() },
	} {
		attempt := opt
		change(&attempt)
		_, e := next.StartExec(ctx, attempt)
		expectCode(t, e, "IDEMPOTENCY_CONFLICT")
	}
	if err := next.Close(); err != nil {
		t.Fatal(err)
	}
	// Recreate the 1.0.2 record shape without a request fingerprint.
	if err := s.Put("jobs", same.ID, same); err != nil {
		t.Fatal(err)
	}
	old, err := New(cfg, hosts.get, s)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	_, err = old.StartExec(ctx, opt)
	expectCode(t, err, "IDEMPOTENCY_UNVERIFIED")
	if len(old.Jobs()) != 1 {
		t.Fatal("unexpected legacy job submission")
	}
}
