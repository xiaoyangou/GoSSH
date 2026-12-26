package service

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"cloudssh/internal/config"
)

// Enforce the production deadline on a real socket while shortening only the
// test's wall-clock delay. This exercises body I/O and request-slot release.
type testDeadlineWriter struct {
	http.ResponseWriter
	t *testing.T
}

func (w testDeadlineWriter) SetReadDeadline(deadline time.Time) error {
	if !deadline.IsZero() {
		left := time.Until(deadline)
		if left < 29*time.Second || left > 31*time.Second {
			w.t.Errorf("control body deadline = %v, want 30 seconds", left)
		}
		deadline = time.Now().Add(50 * time.Millisecond)
	}
	return http.NewResponseController(w.ResponseWriter).SetReadDeadline(deadline)
}

func TestControlBodyDeadlineReleasesRequestBudget(t *testing.T) {
	for _, path := range []string{"/api/auth/login", "/oauth/token", "/mcp"} {
		t.Run(path, func(t *testing.T) {
			a := &App{Config: config.Default(), requestSlots: make(chan struct{}, 1)}
			a.Config.AllowInsecureLoopback = true
			finished := make(chan error, 1)
			h := a.transportGuard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, err := io.ReadAll(r.Body)
				finished <- err
				http.Error(w, "body timed out", http.StatusRequestTimeout)
			}))
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				h.ServeHTTP(testDeadlineWriter{w, t}, r)
			}))
			a.Config.PublicURL = "http://" + srv.Listener.Addr().String()
			srv.Start()
			defer srv.Close()
			conn, err := net.DialTimeout("tcp", srv.Listener.Addr().String(), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(2 * time.Second))
			_, err = io.WriteString(conn, "POST "+path+" HTTP/1.1\r\nHost: "+srv.Listener.Addr().String()+"\r\nContent-Length: 100\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{")
			if err != nil {
				t.Fatal(err)
			}
			line, err := bufio.NewReader(conn).ReadString('\n')
			if err != nil || !strings.Contains(line, "408") {
				t.Fatalf("response=%q error=%v", line, err)
			}
			select {
			case err := <-finished:
				if err == nil {
					t.Fatal("incomplete body was accepted")
				}
			case <-time.After(time.Second):
				t.Fatal("slow body retained the request slot")
			}
			deadline := time.Now().Add(time.Second)
			for len(a.requestSlots) != 0 && time.Now().Before(deadline) {
				time.Sleep(time.Millisecond)
			}
			if len(a.requestSlots) != 0 {
				t.Fatal("request slot not released")
			}
		})
	}
}
