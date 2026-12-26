package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWebSessionHours(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"public_url":"https://gateway.example"}`), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil || cfg.WebSessionTTL() != 90*24*time.Hour {
		t.Fatalf("legacy config: %v %v", cfg.WebSessionTTL(), err)
	}
	for _, tc := range []struct {
		secure      bool
		hours, want int
	}{
		{true, 0, 2160}, {true, 1, 1}, {true, 12, 12}, {true, 2160, 2160}, {true, 2161, -1}, {true, -1, -1},
		{false, 0, 12}, {false, 13, -1}, {false, 1, 1},
	} {
		c := Default()
		if !tc.secure {
			c.PublicURL = "http://127.0.0.1:8443"
			c.AllowInsecureLoopback = true
		}
		c.WebSessionHours = tc.hours
		err := c.Validate()
		if (err != nil) != (tc.want < 0) || tc.want >= 0 && c.WebSessionTTL() != time.Duration(tc.want)*time.Hour {
			t.Errorf("%+v TTL=%v err=%v", tc, c.WebSessionTTL(), err)
		}
	}
}
