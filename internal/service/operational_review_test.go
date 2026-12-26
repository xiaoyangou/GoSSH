package service

import (
	"context"
	"fmt"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestReviewPolling(t *testing.T) {
	e := newTestEnv(t)
	e.trust(t)
	token := e.token(t, []string{"jobs", "exec", "hosts:read"}, []string{e.host.ID})
	client := e.mcp(t, token)
	job := call(t, client, "exec", map[string]any{"host_id": e.host.ID, "command": "sleep 4", "background": true}, false)
	var wg sync.WaitGroup
	var deferred atomic.Int32
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := client.CallTool(context.Background(), &mcp.CallToolParams{Name: "jobs", Arguments: map[string]any{"action": "wait", "job_id": job["job_id"], "wait_ms": 3800}})
			if err != nil || res.IsError {
				t.Error("wait failed")
			} else if fields := res.StructuredContent.(map[string]any); fields["wait_deferred"] == true && fields["retry_after_ms"] != nil {
				deferred.Add(1)
			}
		}()
	}
	until := time.Now().Add(time.Second)
	for (deferred.Load() < 4 || len(e.app.longWaiters) < 4) && time.Now().Before(until) {
		time.Sleep(time.Millisecond * 5)
	}
	if deferred.Load() != 4 || len(e.app.longWaiters) != 4 {
		t.Errorf("expected 4 deferred, got %d", deferred.Load())
	}
	t.Log("slots", len(e.app.requestSlots), "queue", len(e.app.requestQueue), "jobs", len(e.app.SSH.Jobs()))
	for _, p := range []string{"/api/auth/status", "/api/metrics", "/healthz"} {
		res, err := e.client.Get(e.url + p)
		if err != nil {
			t.Fatal(err)
		}
		t.Log(p, res.StatusCode, "retry-after", res.Header.Get("Retry-After"))
		res.Body.Close()
		if res.StatusCode != 200 {
			t.Errorf("unexpected busy response: %d", res.StatusCode)
		}
	}
	req, _ := http.NewRequest("POST", e.url+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"jobs","arguments":{"action":"list","limit":1}}}`))
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	for i := 0; i < 2; i++ {
		r := req.Clone(context.Background())
		r.Body, _ = req.GetBody()
		start := time.Now()
		res, err := e.client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		t.Log("jobs list", res.StatusCode, "ms", time.Since(start).Milliseconds(), "retry-after", res.Header.Get("Retry-After"))
		res.Body.Close()
		if res.StatusCode != 200 {
			t.Errorf("unexpected busy response: %d", res.StatusCode)
		}
		wg.Wait()
	}
}
func TestReviewRetry(t *testing.T) {
	e := newTestEnv(t)
	e.trust(t)
	client := e.mcp(t, e.token(t, []string{"jobs", "exec"}, []string{e.host.ID}))
	args := map[string]any{"host_id": e.host.ID, "command": "printf first", "idempotency_key": "sample-request-1", "wait_ms": 3000}
	first := call(t, client, "exec", args, false)
	args["command"] = "printf second"
	second := call(t, client, "exec", args, true)
	if second["error"].(map[string]any)["code"] != "IDEMPOTENCY_CONFLICT" || len(e.app.SSH.Jobs()) != 1 {
		t.Fatal("changed input reused key")
	}
	args["previous_job_id"] = first["job_id"]
	args["idempotency_key"] = "sample-request-2"
	retry := call(t, client, "exec", args, false)
	id := retry["job_id"].(string)
	if retry["previous_job_id"] != first["job_id"] {
		t.Fatal("missing relation")
	}
	// Simulate an older release's extra metadata.
	if err := e.app.DB.Put("job_retry", id, map[string]any{"previous_job_id": first["job_id"]}); err != nil {
		t.Fatal(err)
	}
	call(t, client, "jobs", map[string]any{"action": "delete", "job_id": id}, false)
	for _, kind := range []string{"jobs", "job_retry"} {
		raw, err := e.app.DB.GetRaw(kind, id)
		if len(raw) != 0 || err != nil {
			t.Fatal("orphan retry metadata")
		}
	}
}
func TestReviewQueueTimeout(t *testing.T) {
	e := newTestEnv(t)
	e.trust(t)
	client := e.mcp(t, e.token(t, []string{"jobs", "exec"}, []string{e.host.ID}))
	for i := 0; i < 4; i++ {
		call(t, client, "exec", map[string]any{"host_id": e.host.ID, "command": fmt.Sprintf("sleep 2; printf %d", i), "background": true}, false)
	}
	start := time.Now()
	r := call(t, client, "exec", map[string]any{"host_id": e.host.ID, "command": "printf ok", "timeout_seconds": 1, "wait_ms": 3500}, false)
	if r["state"] != "timed_out" || r["stdout"] != "" || r["queue_ms"].(float64) < 900 || r["cancel_verified"] != true {
		t.Fatal(r)
	}
	t.Logf("timeout=1s observed=%dms state=%v duration_ms=%v stdout=%v", time.Since(start).Milliseconds(), r["state"], r["duration_ms"], r["stdout"])
}

func TestCachedSchemaListFilters(t *testing.T) {
	e := newTestEnv(t)
	e.trust(t)
	c := e.mcp(t, e.token(t, []string{"exec", "jobs", "shell"}, []string{e.host.ID}))
	call(t, c, "exec", map[string]any{"host_id": e.host.ID, "command": "true", "wait_ms": 4000}, false)
	for _, tc := range []struct {
		name, state string
		total       float64
	}{{"jobs", "succeeded", 1}, {"jobs", "failed", 0}, {"shell_control", "connected", 0}} {
		v := call(t, c, tc.name, map[string]any{"action": "list?state=" + tc.state + "&host_id=" + e.host.ID}, false)
		if v["total"] != tc.total {
			t.Fatal(tc, v)
		}
	}
	for _, action := range []string{"list?state=a&state=b", "list?action=delete", "list?state=", "list?other=x"} {
		call(t, c, "jobs", map[string]any{"action": action}, true)
	}
	if len(e.app.SSH.Jobs()) != 1 {
		t.Fatal("list changed data")
	}
}
