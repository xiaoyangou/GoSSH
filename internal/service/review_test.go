package service

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cloudssh/internal/auth"
	"cloudssh/internal/sshcore"
	"cloudssh/internal/testssh"
	"cloudssh/internal/transfer"
)

func TestReviewPatchExpansionBudgetPreservesOriginal(t *testing.T) {
	app, target, host := knownHostsApp(t)
	host.Auth = &Credential{Type: "password", Password: target.Password}
	if _, err := app.SaveHost(host, true); err != nil {
		t.Fatal(err)
	}
	ctx := auth.WithPrincipal(context.Background(), auth.Principal{ID: "review", Admin: true})
	if err := app.TrustHost(ctx, host.ID, target.Fingerprint); err != nil {
		t.Fatal(err)
	}
	// Even a regressed implementation allocates at most four MiB here. The
	// assertion distinguishes a pre-allocation quota rejection from FSWrite's
	// later generic size error without risking an OOM in the test runner.
	for _, tc := range []struct {
		name, source, replacement string
		count                     int
	}{
		{"four_mebibytes", "aa", strings.Repeat("x", 2<<20), 2},
		{"two_bytes_over_budget", "aa", strings.Repeat("x", (1<<20)+1), 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			name := filepath.Join(target.Root, tc.name)
			if err := os.WriteFile(name, []byte(tc.source), 0600); err != nil {
				t.Fatal(err)
			}
			_, err := app.FSPatch(ctx, FSInput{HostID: host.ID, Path: name, Old: "a", New: tc.replacement, Count: tc.count})
			var problem *transfer.Error
			if !errors.As(err, &problem) || problem.Code != "QUOTA_EXCEEDED" {
				t.Fatalf("need projected-size rejection before replacement; got %v", err)
			}
			data, err := os.ReadFile(name)
			if err != nil || string(data) != tc.source {
				t.Fatalf("rejected patch modified original: %q %v", data, err)
			}
		})
	}
}

func TestReviewRetryRejectsConnectingJob(t *testing.T) {
	app, _, _ := knownHostsApp(t)
	target, err := testssh.Start(testssh.Options{Root: t.TempDir(), KeyboardInteractive: true, OTP: "review-only-code"})
	if err != nil {
		t.Fatal(err)
	}
	// SSH.Close releases the deliberately unanswered OTP before fixture Close
	// waits for its authenticated connection workers.
	defer target.Close()
	defer app.SSH.Close()
	host, err := app.SaveHost(Host{Name: "OTP pending", Address: target.Address, Port: target.Port, User: target.Username, Auth: &Credential{Type: "keyboard-interactive"}}, false)
	if err != nil {
		t.Fatal(err)
	}
	ctx := auth.WithPrincipal(context.Background(), auth.Principal{ID: "review", Admin: true})
	if err = app.TrustHost(ctx, host.ID, target.Fingerprint); err != nil {
		t.Fatal(err)
	}
	first, err := app.SSH.StartExec(ctx, sshcore.ExecOptions{HostID: host.ID, Owner: "review", Command: "printf once", Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		job, err := app.SSH.Job(first.ID)
		if err != nil {
			t.Fatal(err)
		}
		if job.State == "connecting" && len(app.SSH.AuthChallenges()) != 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("OTP job did not enter connecting: %+v", job)
		}
		time.Sleep(5 * time.Millisecond)
	}
	_, err = app.Execute(ctx, "exec", Input{HostID: host.ID, Command: "printf twice", Background: true, PreviousJobID: first.ID})
	if err == nil {
		t.Fatal("retry accepted while original is waiting for OTP; both could execute after authentication")
	}
	if jobs := app.SSH.Jobs(); len(jobs) != 1 {
		t.Fatalf("retry rejection submitted a second job: %+v", jobs)
	}
}
