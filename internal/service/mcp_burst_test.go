package service

import (
	"context"
	"fmt"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"testing"
	"time"
)

func TestMCPBurstAndImmediateReuse(t *testing.T) {
	e := newTestEnv(t)
	e.trust(t)
	client := e.mcp(t, e.token(t, []string{"exec", "jobs"}, []string{e.host.ID}))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	type answer struct {
		res *mcp.CallToolResult
		err error
	}
	deferred := 0
	for wave := range 5 {
		out := make(chan answer, 32)
		for i := range 32 {
			go func() {
				cmd := "true"
				if wave == 0 {
					cmd = "sleep 0.1"
				}
				r, err := client.CallTool(ctx, &mcp.CallToolParams{Name: "exec", Arguments: map[string]any{"host_id": e.host.ID, "command": cmd, "wait_ms": 3000, "idempotency_key": fmt.Sprintf("batch-%d-%d", wave, i)}})
				out <- answer{r, err}
			}()
		}
		for range 32 {
			v := <-out
			if v.err != nil || v.res.IsError {
				t.Fatalf("submission %v %v", v.err, v.res)
			}
			data := v.res.StructuredContent.(map[string]any)
			if data["job_id"] == nil {
				t.Fatal(data)
			}
			if data["wait_deferred"] == true {
				deferred++
			}
		}
	}
	if deferred == 0 {
		t.Fatal("no deferred command")
	}
	for _, j := range e.app.SSH.Jobs() {
		final, err := e.app.SSH.WaitJob(ctx, j.ID, 10*time.Second)
		if err != nil || final.State != "succeeded" {
			t.Fatal(final, err)
		}
	}
	r := call(t, client, "exec", map[string]any{"host_id": e.host.ID, "command": "printf accepted", "wait_ms": 3000}, false)
	if r["stdout"] != "accepted" || r["jobs_outstanding"] != float64(0) || len(e.app.SSH.Jobs()) != 161 {
		t.Fatal(r)
	}
	t.Logf("161 jobs finished without archiving; %d deferred responses", deferred)
}
