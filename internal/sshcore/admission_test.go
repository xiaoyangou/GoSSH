package sshcore

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestBurstBeyondLegacyHistoryLimit(t *testing.T) {
	store := newStore()
	h := &hostMap{hosts: map[string]Host{}}
	cfg := Config{DataDir: t.TempDir(), MaxJobs: 1, MaxQueuedJobs: 191}
	m, err := New(cfg, h.get, store)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	// Hold the sole worker. No SSH command can run during this stress test.
	m.jobSlots <- struct{}{}
	ctx := context.Background()
	type answer struct {
		j   JobInfo
		err error
	}
	start := make(chan struct{})
	results := make(chan answer, 240)
	for i := range 240 {
		go func() {
			<-start
			j, e := m.StartExec(ctx, ExecOptions{Owner: "a", HostID: "h", Command: "true", IdempotencyKey: fmt.Sprint(i)})
			results <- answer{j, e}
		}()
	}
	close(start)
	ids := []string{}
	for range 240 {
		a := <-results
		if a.err != nil {
			expectCode(t, a.err, "BUSY")
			continue
		}
		ids = append(ids, a.j.ID)
	}
	if len(ids) != 192 {
		t.Fatal(len(ids))
	}
	replay := ExecOptions{Owner: "a", HostID: "h", Command: "true", IdempotencyKey: "0"}
	// One accepted key must still resolve even at saturation.
	for i := range 240 {
		replay.IdempotencyKey = fmt.Sprint(i)
		j, e := m.StartExec(ctx, replay)
		if e == nil && j.Deduplicated {
			break
		}
		if i == 239 {
			t.Fatal("lost replay")
		}
	}
	for _, id := range ids {
		if _, e := m.CancelJob(id); e != nil {
			t.Fatal(e)
		}
	}
	for _, id := range ids {
		j, e := m.WaitJob(ctx, id, time.Second)
		if e != nil || j.State != "cancelled" {
			t.Fatal(j, e)
		}
	}
	if n, _ := m.JobCapacity(); n != 0 || m.Stats()["jobs_input_bytes"] != 0 {
		t.Fatal(m.Stats())
	}
	<-m.jobSlots
	for range 10 {
		j, e := m.StartExec(ctx, ExecOptions{Owner: "a", HostID: "missing", Command: "true"})
		if e != nil {
			t.Fatal(e)
		}
		j, e = m.WaitJob(ctx, j.ID, time.Second)
		if e != nil || j.State != "failed" {
			t.Fatal(j, e)
		}
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	next, err := New(cfg, h.get, store)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	if len(next.Jobs()) != 202 || next.Stats()["jobs_outstanding"] != 0 {
		t.Fatal(next.Stats())
	}
	j, e := next.StartExec(ctx, replay)
	if e != nil || !j.Deduplicated {
		t.Fatal(j, e)
	}
	if e = next.DeleteJob(j.ID); e != nil {
		t.Fatal(e)
	}
	fresh, e := next.StartExec(ctx, replay)
	if e != nil || fresh.Deduplicated || fresh.ID == j.ID {
		t.Fatal(fresh, e)
	}
}

func TestPendingInputBudgetAndRelease(t *testing.T) {
	m := newManager(t, &hostMap{hosts: map[string]Host{}}, newStore())
	for range cap(m.jobSlots) {
		m.jobSlots <- struct{}{}
	}
	opt := ExecOptions{HostID: "h", Owner: "o", Command: "true", Stdin: strings.Repeat("x", 2<<20)}
	var first JobInfo
	for i := range 7 {
		j, e := m.StartExec(context.Background(), opt)
		if e != nil {
			t.Fatal(e)
		}
		if i == 0 {
			first = j
		}
	}
	_, e := m.StartExec(context.Background(), opt)
	expectCode(t, e, "BUSY")
	m.CancelJob(first.ID)
	m.WaitJob(context.Background(), first.ID, time.Second)
	if _, e = m.StartExec(context.Background(), opt); e != nil {
		t.Fatal(e)
	}
}
