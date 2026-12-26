package service

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// This acceptance gate deliberately uses the official MCP client across the
// real HTTP/OAuth boundary, real SSH/SFTP, a real C compiler and real tar. It
// never contacts a user's server or claims a generated URL is a chat attachment.
func TestOfficialMCPDeveloperLifecycle(t *testing.T) {
	for _, tool := range []string{"cc", "tar", "gzip"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("real development workflow requires %s: %v", tool, err)
		}
	}
	e := newTestEnv(t)
	e.trust(t)
	token := e.token(t, []string{"hosts:read", "exec", "jobs", "shell", "files:read", "files:write"}, []string{e.host.ID})
	m := e.mcp(t, token)
	root := e.target.Root
	source := "#include <stdio.h>\nint main(void) { puts(\"DEVELOPER_WORKFLOW_OK 42\"); return 0; }\n"
	call(t, m, "fs_write", map[string]any{"host_id": e.host.ID, "path": filepath.Join(root, "demo.c"), "text": source, "create_only": true}, false)
	// The marker prevents a fast compiler or a slow test machine from finishing
	// before the client-disconnect assertion. The marker itself is written over
	// MCP only after establishing a new client session.
	command := "set -eu; printf 'COMPILE_STARTED\\n'; while test ! -f allow-build; do sleep 0.05; done; cc -O2 -Wall -Werror demo.c -o demo; ./demo | tee result.txt; tar -czf release.tar.gz demo.c demo result.txt; printf 'ARCHIVE_READY\\n'; printf 'compiler_workflow_diagnostic\\n' >&2"
	submitted := call(t, m, "exec", map[string]any{"host_id": e.host.ID, "command": command, "cwd": root, "background": true, "timeout_seconds": 20, "idempotency_key": "developer-lifecycle-build"}, false)
	jobID, ok := submitted["job_id"].(string)
	if !ok || jobID == "" {
		t.Fatalf("background execution omitted its durable ID: %#v", submitted)
	}
	var stdout, stderr strings.Builder
	var outCursor, errCursor int64
	read := func(stream string, cursor *int64, output *strings.Builder) {
		t.Helper()
		chunk := call(t, m, "jobs", map[string]any{"action": "read", "job_id": jobID, "stream": stream, "cursor": *cursor, "limit": 8, "wait_ms": 200}, false)
		text, _ := chunk["text"].(string)
		next := int64(chunk["next_cursor"].(float64))
		if chunk["gap"] == true || next != *cursor+int64(len(text)) {
			t.Fatalf("incremental log skipped or duplicated bytes: cursor=%d chunk=%#v", *cursor, chunk)
		}
		output.WriteString(text)
		*cursor = next
	}
	deadline := time.Now().Add(3 * time.Second)
	for outCursor == 0 && time.Now().Before(deadline) {
		read("stdout", &outCursor, &stdout)
	}
	if outCursor == 0 {
		t.Fatal("build did not emit its start marker")
	}
	beforeDisconnect := call(t, m, "jobs", map[string]any{"action": "status", "job_id": jobID}, false)
	if beforeDisconnect["state"] != "running" {
		t.Fatalf("expected an active remote job before HTTP disconnect: %#v", beforeDisconnect)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	http.DefaultTransport.(*http.Transport).CloseIdleConnections()
	m = e.mcp(t, token)
	afterReconnect := call(t, m, "jobs", map[string]any{"action": "status", "job_id": jobID}, false)
	if afterReconnect["state"] != "running" || afterReconnect["job_id"] != jobID {
		t.Fatalf("HTTP reconnect changed or cancelled the independent job: %#v", afterReconnect)
	}
	call(t, m, "fs_write", map[string]any{"host_id": e.host.ID, "path": filepath.Join(root, "allow-build"), "text": "continue\n", "create_only": true}, false)
	deadline = time.Now().Add(12 * time.Second)
	var final map[string]any
	for time.Now().Before(deadline) {
		read("stdout", &outCursor, &stdout)
		read("stderr", &errCursor, &stderr)
		final = call(t, m, "jobs", map[string]any{"action": "status", "job_id": jobID}, false)
		state, _ := final["state"].(string)
		if state != "running" && state != "queued" && state != "connecting" && outCursor == int64(final["stdout_cursor"].(float64)) && errCursor == int64(final["stderr_cursor"].(float64)) {
			break
		}
	}
	if final["state"] != "succeeded" || final["exit_code"] != float64(0) {
		t.Fatalf("real compile/run/archive did not succeed: job=%#v stdout=%q stderr=%q", final, stdout.String(), stderr.String())
	}
	if stdout.String() != "COMPILE_STARTED\nDEVELOPER_WORKFLOW_OK 42\nARCHIVE_READY\n" || stderr.String() != "compiler_workflow_diagnostic\n" {
		t.Fatalf("separate incremental logs differ: stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
	sourceArchive := filepath.Join(root, "release.tar.gz")
	targetArchive := filepath.Join(root, "published.tar.gz")
	ticket := call(t, m, "fs_transfer", map[string]any{"action": "copy", "source_host": e.host.ID, "source_path": sourceArchive, "target_host": e.host.ID, "target_path": targetArchive}, false)
	ticketID := ticket["id"].(string)
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		ticket = call(t, m, "fs_transfer", map[string]any{"action": "status", "ticket_id": ticketID}, false)
		if ticket["state"] == "succeeded" || ticket["state"] == "failed" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if ticket["state"] != "succeeded" {
		t.Fatalf("archive transfer did not commit: %#v", ticket)
	}
	left := call(t, m, "fs_manage", map[string]any{"action": "sha256", "host_id": e.host.ID, "path": sourceArchive}, false)
	right := call(t, m, "fs_manage", map[string]any{"action": "sha256", "host_id": e.host.ID, "path": targetArchive}, false)
	archive, err := os.ReadFile(targetArchive)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(archive)
	want := hex.EncodeToString(sum[:])
	if left["sha256"] != want || right["sha256"] != want || ticket["target_sha256"] != want || ticket["received_sha256"] != want {
		t.Fatalf("independent source/destination/archive checksums differ: source=%v target=%v ticket=%#v", left, right, ticket)
	}
	zr, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	tr := tar.NewReader(zr)
	contents := map[string][]byte{}
	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(io.LimitReader(tr, 1<<20))
		if err != nil {
			t.Fatal(err)
		}
		contents[header.Name] = data
	}
	if string(contents["demo.c"]) != source || string(contents["result.txt"]) != "DEVELOPER_WORKFLOW_OK 42\n" || len(contents["demo"]) == 0 {
		t.Fatalf("real archive did not contain the compiled workflow outputs: members=%d", len(contents))
	}
	shell := call(t, m, "shell_open", map[string]any{"host_id": e.host.ID, "name": "Development handoff"}, false)
	sessionID := shell["session_id"].(string)
	e.json(t, "POST", "/api/sessions/"+sessionID+"/control", map[string]any{"action": "takeover"}, 200)
	denied := call(t, m, "shell_write", map[string]any{"session_id": sessionID, "text": "printf should-not-run\\n\n"}, true)
	if problem, _ := denied["error"].(map[string]any); problem["code"] != "INPUT_LOCKED" {
		t.Fatalf("Web takeover did not block the AI writer with INPUT_LOCKED: %#v", denied)
	}
	e.json(t, "POST", "/api/sessions/"+sessionID+"/control", map[string]any{"action": "close"}, 200)
	t.Logf("real C compile/run/tar, HTTP disconnect/reconnect, %d+%d incremental log bytes, archive copy SHA256=%s and Web takeover all passed", outCursor, errCursor, want)
}
