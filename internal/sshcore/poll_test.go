package sshcore

import (
	"context"
	"testing"
	"time"
)

func TestShellPollFinishesOnSilentDetach(t *testing.T) {
	l, err := newStreamLog("", 4096, 4096)
	if err != nil {
		t.Fatal(err)
	}
	s := &shell{info: ShellInfo{ID: "test", State: "connected"}, log: l}
	m := &Manager{shells: map[string]*shell{"test": s}}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	done := make(chan ReadResult, 1)
	go func() { r, _ := m.ReadShell(ctx, "test", 0, 32768, 20*time.Second); done <- r }()
	time.Sleep(40 * time.Millisecond)
	s.mu.Lock()
	l.cool()
	s.info.State = "recoverable"
	s.mu.Unlock()
	select {
	case r := <-done:
		if r.State != "recoverable" || r.NextCursor != 0 {
			t.Fatal(r)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("read kept waiting for output after detach")
	}
}

func TestFutureCursorRejectedWithoutLongPoll(t *testing.T) {
	l, err := newStreamLog("", 4096, 4096)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_, err = l.read(ctx, 10, 4096, time.Second)
	if err == nil || ctx.Err() != nil {
		t.Fatalf("unexpected wait for invalid cursor: %v", err)
	}
}
