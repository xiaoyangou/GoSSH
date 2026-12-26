package transfer

import (
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/pkg/sftp"
)

func TestHashFileRejectsSpecialFilesBeforeOpen(t *testing.T) {
	f := setup(t, Config{})
	fifo := filepath.Join(f.src.Root, "fifo")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	deviceLink := filepath.Join(f.src.Root, "device-link")
	if err := os.Symlink("/dev/zero", deviceLink); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/dev/zero", fifo, deviceLink, f.src.Root} {
		t.Run(filepath.Base(p), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			client, done, err := f.ssh.SFTP(ctx, "src")
			if err != nil {
				t.Fatal(err)
			}
			defer done()
			_, err = HashFile(ctx, client, p)
			code(t, err, "INVALID_PATH")
		})
	}
	for _, data := range [][]byte{nil, []byte("finite regular bytes")} {
		p := filepath.Join(f.src.Root, "regular")
		writeFile(t, p, data)
		client, done, err := f.ssh.SFTP(context.Background(), "src")
		if err != nil {
			t.Fatal(err)
		}
		sum, err := HashFile(context.Background(), client, p)
		done()
		if err != nil || sum != digest(data) {
			t.Fatalf("regular checksum %q %v", sum, err)
		}
	}
}

// Grow a real file immediately before its first SFTP READ, after both STAT
// replies. This exercises the bound deterministically without large data or a
// timing-dependent writer loop.
type growOnRead struct {
	*os.File
	path string
	once sync.Once
	err  error
}

func (f *growOnRead) ReadAt(b []byte, offset int64) (int, error) {
	f.once.Do(func() {
		w, err := os.OpenFile(f.path, os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			f.err = err
			return
		}
		_, f.err = w.Write([]byte("grew"))
		if err := w.Close(); f.err == nil {
			f.err = err
		}
	})
	if f.err != nil {
		return 0, f.err
	}
	return f.File.ReadAt(b, offset)
}

type growingHashHandler struct{ path string }

func (h growingHashHandler) Fileread(*sftp.Request) (io.ReaderAt, error) {
	f, err := os.Open(h.path)
	if err != nil {
		return nil, err
	}
	return &growOnRead{File: f, path: h.path}, nil
}

func (h growingHashHandler) Filelist(*sftp.Request) (sftp.ListerAt, error) {
	st, err := os.Stat(h.path)
	if err != nil {
		return nil, err
	}
	return oneFileInfo{st}, nil
}

type oneFileInfo struct{ os.FileInfo }

func (f oneFileInfo) ListAt(out []os.FileInfo, offset int64) (int, error) {
	if offset != 0 || len(out) == 0 {
		return 0, io.EOF
	}
	out[0] = f.FileInfo
	return 1, io.EOF
}

func TestHashFileRejectsGrowthDuringRead(t *testing.T) {
	p := filepath.Join(t.TempDir(), "growing")
	writeFile(t, p, []byte("seed"))
	serverSide, clientSide := net.Pipe()
	handler := growingHashHandler{p}
	server := sftp.NewRequestServer(serverSide, sftp.Handlers{FileGet: handler, FileList: handler})
	finished := make(chan struct{})
	go func() { defer close(finished); _ = server.Serve(); _ = server.Close() }()
	client, err := sftp.NewClientPipe(clientSide, clientSide, sftp.UseConcurrentReads(false))
	if err != nil {
		serverSide.Close()
		clientSide.Close()
		t.Fatal(err)
	}
	defer func() {
		_ = client.Close()
		_ = server.Close()
		<-finished
	}()
	_, err = HashFile(context.Background(), client, "/growing")
	code(t, err, "SOURCE_CHANGED")
	if data := readFile(t, p); string(data) != "seedgrew" {
		t.Fatalf("growth fixture did not run: %q", data)
	}
}
