package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func TestCLIStreamUploadAndRangeDownload(t *testing.T) {
	data := bytes.Repeat([]byte{0, 1, 2, 255, 13, 10}, 65536)
	dir := t.TempDir()
	src := filepath.Join(dir, "source.bin")
	if e := os.WriteFile(src, data, 0600); e != nil {
		t.Fatal(e)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "PUT" {
			if r.Header.Get("Upload-Offset") != "123" || r.ContentLength != int64(len(data)-123) {
				t.Errorf("invalid offset/size")
			}
			b, e := io.ReadAll(r.Body)
			if e != nil || !bytes.Equal(b, data[123:]) {
				t.Errorf("uploaded data differ")
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"state":"succeeded"}`))
			return
		}
		http.ServeContent(w, r, "payload.bin", time.Unix(1700000000, 0), bytes.NewReader(data))
	}))
	defer srv.Close()
	urlfile := filepath.Join(dir, "url")
	_ = os.WriteFile(urlfile, []byte(srv.URL), 0600)
	if e := run([]string{"upload", "-url-file", urlfile, "-file", src, "-offset", "123", "-allow-loopback-http"}); e != nil {
		t.Fatal(e)
	}
	dst := filepath.Join(dir, "destination.bin")
	_ = os.WriteFile(dst+".cloudssh.part", data[:123], 0600)
	if e := run([]string{"download", "-url-file", urlfile, "-file", dst, "-offset", "123", "-sha256", sum(data), "-allow-loopback-http"}); e != nil {
		t.Fatal(e)
	}
	b, e := os.ReadFile(dst)
	if e != nil || !bytes.Equal(b, data) {
		t.Fatal("download differs")
	}
}
func TestCLIRejectsUnsafeResumeAndPreservesDestination(t *testing.T) {
	dir := t.TempDir()
	data := []byte("original")
	dst := filepath.Join(dir, "result")
	target := filepath.Join(dir, "protected")
	_ = os.WriteFile(target, data, 0600)
	if e := os.Symlink(target, dst+".cloudssh.part"); e != nil {
		t.Fatal(e)
	}
	if e := run([]string{"download", "-url", "http://127.0.0.1:1", "-file", dst, "-offset", "8", "-sha256", sum(data), "-allow-loopback-http"}); e == nil {
		t.Fatal("symlink resume accepted")
	}
	got, _ := os.ReadFile(target)
	if !bytes.Equal(got, data) {
		t.Fatal("symlink target modified")
	}
	if e := run([]string{"download", "-url", "http://127.0.0.1:1", "-file", dst, "-offset", "8", "-allow-loopback-http"}); e == nil {
		t.Fatal("unverified resume accepted")
	}
	if e := run([]string{"download", "-url", "http://example.com/x", "-file", dst, "-allow-loopback-http"}); e == nil {
		t.Fatal("external plaintext allowed")
	}
}
