package sshcore

import (
	"bytes"
	"context"
	"testing"
)

func BenchmarkTerminalRing32K(b *testing.B) {
	l, err := newStreamLog("", 32<<10, 8<<20)
	if err != nil {
		b.Fatal(err)
	}
	defer l.Close()
	payload := bytes.Repeat([]byte("a"), 32<<10)
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	for b.Loop() {
		if _, err := l.Write(payload); err != nil {
			b.Fatal(err)
		}
		r, err := l.read(context.Background(), -int64(len(payload)), len(payload), 0)
		if err != nil || len(r.Data) != len(payload) {
			b.Fatal("short read")
		}
	}
}

func TestRingWrappingAndEmptyReads(t *testing.T) {
	for _, size := range []int{4096, 7901, 32 << 10, 64 << 10} {
		l, err := newStreamLog("", size, 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		var written []byte
		for _, length := range []int{0, 5, 4090, 2, 65713, 2433, 19, 32768, 32769, 1, 0} {
			chunk := make([]byte, length)
			for i := range chunk {
				chunk[i] = byte((i + len(written)) % 251)
			}
			written = append(written, chunk...)
			if _, err = l.Write(chunk); err != nil {
				t.Fatal(err)
			}
			start := max(0, len(written)-size)
			for _, at := range []int{0, start, (start + len(written)) / 2, len(written)} {
				r, err := l.read(context.Background(), int64(at), 32768, 0)
				lo := max(start, at)
				hi := min(lo+32768, len(written))
				if err != nil || !bytes.Equal(r.Data, written[lo:hi]) || r.Gap != (at < start) || r.NextCursor != int64(hi) {
					t.Fatalf("size=%d length=%d cursor=%d unexpected bytes or gap, err=%v", size, length, at, err)
				}
			}
		}
		l.Close()
	}
}
