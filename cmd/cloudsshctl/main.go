// gosshctl transfers binary data using an explicitly issued HTTPS capability.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func main() {
	if e := run(os.Args[1:]); e != nil {
		fmt.Fprintln(os.Stderr, "gosshctl:", e)
		os.Exit(1)
	}
}
func run(args []string) error {
	if len(args) < 1 {
		return errors.New("usage: gosshctl upload|download|sha256 -file PATH [-url URL|-url-file PRIVATE_FILE] [-offset BYTES]")
	}
	op := args[0]
	f := flag.NewFlagSet(op, flag.ContinueOnError)
	raw := f.String("url", "", "short-lived capability URL (prefer -url-file to avoid shell history)")
	urlFile := f.String("url-file", "", "mode-0600 file containing capability URL")
	path := f.String("file", "", "local file")
	offset := f.Int64("offset", 0, "resume offset; must match remote upload ticket")
	expected := f.String("sha256", "", "expected SHA256 of full downloaded file")
	dev := f.Bool("allow-loopback-http", false, "allow HTTP only to loopback for isolated testing")
	if e := f.Parse(args[1:]); e != nil {
		return e
	}
	if *path == "" || *offset < 0 {
		return errors.New("file and nonnegative offset required")
	}
	if op == "sha256" {
		in, e := os.Open(*path)
		if e != nil {
			return e
		}
		defer in.Close()
		h := sha256.New()
		if _, e = io.CopyBuffer(h, in, make([]byte, 32<<10)); e != nil {
			return e
		}
		fmt.Println(hex.EncodeToString(h.Sum(nil)))
		return nil
	}
	if *urlFile != "" {
		st, e := os.Stat(*urlFile)
		if e != nil {
			return e
		}
		if st.Mode().Perm()&0077 != 0 || st.Size() > 16384 {
			return errors.New("url-file must be private and <=16 KiB")
		}
		b, e := os.ReadFile(*urlFile)
		if e != nil {
			return e
		}
		*raw = strings.TrimSpace(string(b))
	}
	u, e := url.Parse(*raw)
	if e != nil || u.Host == "" || u.User != nil {
		return errors.New("invalid capability URL")
	}
	loop := u.Hostname() == "localhost" || net.ParseIP(u.Hostname()) != nil && net.ParseIP(u.Hostname()).IsLoopback()
	if u.Scheme != "https" && !(u.Scheme == "http" && *dev && loop) {
		return errors.New("HTTPS required")
	}
	tr := &http.Transport{Proxy: http.ProxyFromEnvironment, ResponseHeaderTimeout: 0, TLSHandshakeTimeout: 15 * time.Second}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("capability redirects are forbidden") }}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	switch op {
	case "upload":
		in, e := os.Open(*path)
		if e != nil {
			return e
		}
		defer in.Close()
		st, e := in.Stat()
		if e != nil {
			return e
		}
		if !st.Mode().IsRegular() || *offset > st.Size() {
			return errors.New("invalid regular file or offset")
		}
		if _, e = in.Seek(*offset, io.SeekStart); e != nil {
			return e
		}
		r, e := http.NewRequestWithContext(ctx, http.MethodPut, *raw, in)
		if e != nil {
			return errors.New("invalid request")
		}
		r.ContentLength = st.Size() - *offset
		r.Header.Set("Upload-Offset", strconv.FormatInt(*offset, 10))
		r.Header.Set("Content-Type", "application/octet-stream")
		resp, e := client.Do(r)
		if e != nil {
			return errors.New("HTTPS upload failed (URL redacted)")
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			_, _ = io.CopyN(io.Discard, resp.Body, 4096)
			return fmt.Errorf("upload HTTP %d; inspect ticket status and resume explicitly", resp.StatusCode)
		}
		_, e = io.CopyN(os.Stdout, resp.Body, 64<<10)
		if e == io.EOF {
			e = nil
		}
		return e
	case "download":
		if *offset > 0 && *expected == "" {
			return errors.New("resumed download requires expected --sha256 to verify the local prefix and complete source")
		}
		tmp := *path + ".cloudssh.part"
		flags := os.O_CREATE | os.O_EXCL | os.O_WRONLY
		if *offset > 0 {
			flags = os.O_WRONLY
		}
		out, e := os.OpenFile(tmp, flags|syscall.O_NOFOLLOW, 0600)
		if e != nil {
			return e
		}
		defer out.Close()
		st, e := out.Stat()
		if e != nil {
			return e
		}
		if st.Size() != *offset {
			return errors.New("local partial size does not match offset")
		}
		_, _ = out.Seek(*offset, io.SeekStart)
		r, e := http.NewRequestWithContext(ctx, http.MethodGet, *raw, nil)
		if e != nil {
			return e
		}
		if *offset > 0 {
			r.Header.Set("Range", fmt.Sprintf("bytes=%d-", *offset))
		}
		resp, e := client.Do(r)
		if e != nil {
			return errors.New("HTTPS download failed (URL redacted)")
		}
		defer resp.Body.Close()
		if *offset > 0 {
			if resp.StatusCode != 206 || !strings.HasPrefix(resp.Header.Get("Content-Range"), fmt.Sprintf("bytes %d-", *offset)) {
				return errors.New("server did not honor range; partial preserved")
			}
		} else if resp.StatusCode != 200 {
			return fmt.Errorf("download HTTP %d", resp.StatusCode)
		}
		if _, e = io.CopyBuffer(out, resp.Body, make([]byte, 32<<10)); e != nil {
			return e
		}
		if e = out.Sync(); e != nil {
			return e
		}
		out.Close()
		if *expected != "" {
			in, e := os.Open(tmp)
			if e != nil {
				return e
			}
			h := sha256.New()
			_, e = io.CopyBuffer(h, in, make([]byte, 32<<10))
			in.Close()
			if e != nil {
				return e
			}
			if !strings.EqualFold(hex.EncodeToString(h.Sum(nil)), *expected) {
				return errors.New("SHA256 mismatch; original destination preserved")
			}
		}
		if _, e = os.Stat(*path); e == nil {
			return errors.New("destination exists; completed partial retained; move it explicitly")
		}
		if e = os.Link(tmp, *path); e != nil {
			return e
		}
		if e = os.Remove(tmp); e != nil {
			return e
		}
		if *expected != "" {
			fmt.Println("download SHA256 verified and committed:", *path)
		} else {
			fmt.Println("download committed; no expected SHA256 supplied:", *path)
		}
		return nil
	default:
		return errors.New("unknown operation")
	}
}
