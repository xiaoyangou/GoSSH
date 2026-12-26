package sshcore

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const segmentBytes int64 = 1 << 20

type segment struct {
	start, size int64
	path        string
}
type streamLog struct {
	mu           sync.Mutex
	dir          string
	quota        int64
	segmentLimit int64
	ringSize     int
	ring         []byte
	head         int
	count        int
	end          int64
	segments     []segment
	current      *os.File
	notify       chan struct{}
	err          string
	closed       bool
	detached     bool // recoverable shell without a current writer
}

func newStreamLog(dir string, ringSize int, quota int64) (*streamLog, error) {
	return openStreamLog(dir, ringSize, quota, true)
}

func openStreamLog(dir string, ringSize int, quota int64, create bool) (*streamLog, error) {
	if ringSize < 4096 {
		ringSize = 64 << 10
	}
	if quota < 4096 {
		quota = 4096
	}
	segmentLimit := segmentBytes
	if quota < segmentLimit {
		segmentLimit = quota
	}
	// Restored histories have neither a hot ring nor an open file. Only an
	// actual write (including a verified tmux reattachment) needs those.
	l := &streamLog{dir: dir, quota: quota, segmentLimit: segmentLimit, ringSize: ringSize, notify: make(chan struct{})}
	if dir == "" {
		return l, nil
	}
	if create {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return nil, err
		}
	}
	entries, err := os.ReadDir(dir)
	if !create && os.IsNotExist(err) {
		// Do not turn a missing historical log into a seemingly valid empty one.
		return l, nil
	}
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".log") {
			continue
		}
		start, err := strconv.ParseInt(strings.TrimSuffix(entry.Name(), ".log"), 10, 64)
		if err != nil || start < 0 {
			continue
		}
		fi, err := entry.Info()
		if err != nil {
			return nil, err
		}
		if !fi.Mode().IsRegular() || fi.Size() > segmentBytes {
			return nil, fmt.Errorf("unsafe terminal log segment")
		}
		l.segments = append(l.segments, segment{start: start, size: fi.Size(), path: filepath.Join(dir, entry.Name())})
	}
	sort.Slice(l.segments, func(i, j int) bool { return l.segments[i].start < l.segments[j].start })
	for i, seg := range l.segments {
		if seg.start > (1<<63-1)-seg.size {
			return nil, fmt.Errorf("invalid log cursor")
		}
		if i > 0 && l.segments[i-1].start+l.segments[i-1].size != seg.start {
			l.err = "persisted history has a gap or overlap"
		}
	}
	if n := len(l.segments); n > 0 {
		last := l.segments[n-1]
		l.end = last.start + last.size
	}
	// Reopening a historical stream must not remove any prior segments.
	// Rotation is applied on the next write.
	return l, nil
}
func (l *streamLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return len(p), nil
	}
	original := len(p)
	if original > 0 && l.ring == nil {
		l.ring = make([]byte, l.ringSize)
	}
	for len(p) > 0 {
		n := len(p)
		if n > 32<<10 {
			n = 32 << 10
		}
		part := p[:n]
		if l.err == "" && l.dir != "" {
			if err := l.persist(part); err != nil {
				l.err = "history write failed: " + err.Error()
			}
		}
		// One contiguous copy on either side of the wrap, even on large bursts.
		if n >= len(l.ring) {
			copy(l.ring, part[n-len(l.ring):])
			l.head, l.count = 0, len(l.ring)
		} else {
			first := copy(l.ring[l.head:], part)
			copy(l.ring, part[first:])
			l.head = (l.head + n) % len(l.ring)
			l.count = min(l.count+n, len(l.ring))
		}
		l.end += int64(n)
		p = p[n:]
	}
	close(l.notify)
	l.notify = make(chan struct{})
	return original, nil // A full disk must not kill or silently wedge the SSH shell.
}
func (l *streamLog) persist(p []byte) error {
	cursor := l.end
	if len(l.segments) == 0 {
		if err := os.MkdirAll(l.dir, 0700); err != nil {
			return err
		}
	}
	if l.current == nil && len(l.segments) > 0 {
		last := l.segments[len(l.segments)-1]
		if last.size < l.segmentLimit {
			st, err := os.Lstat(last.path)
			if err != nil || !st.Mode().IsRegular() || st.Size() != last.size {
				return fmt.Errorf("history segment changed before append")
			}
			f, err := os.OpenFile(last.path, os.O_WRONLY|os.O_APPEND, 0600)
			if err != nil {
				return err
			}
			if opened, err := f.Stat(); err != nil || !os.SameFile(st, opened) || opened.Size() != last.size {
				_ = f.Close()
				return fmt.Errorf("history segment changed during append")
			}
			l.current = f
		}
	}
	for len(p) > 0 {
		if l.current == nil {
			path := filepath.Join(l.dir, fmt.Sprintf("%020d.log", cursor))
			f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			if err != nil {
				return err
			}
			l.current = f
			l.segments = append(l.segments, segment{start: cursor, path: path})
		}
		last := &l.segments[len(l.segments)-1]
		n := len(p)
		if int64(n) > l.segmentLimit-last.size {
			n = int(l.segmentLimit - last.size)
		}
		written, err := l.current.Write(p[:n])
		last.size += int64(written)
		cursor += int64(written)
		if err != nil {
			return err
		}
		if written != n {
			return io.ErrShortWrite
		}
		p = p[n:]
		if last.size == l.segmentLimit {
			if err := l.current.Sync(); err != nil {
				return err
			}
			if err := l.current.Close(); err != nil {
				return err
			}
			l.current = nil
		}
		for len(l.segments) > 1 && cursor-l.segments[0].start > l.quota {
			if err := os.Remove(l.segments[0].path); err != nil {
				return err
			}
			l.segments = l.segments[1:]
		}
	}
	return nil
}
func (l *streamLog) bounds() (int64, int64, string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.startLocked(), l.end, l.err
}
func (l *streamLog) snapshotBounds(previous int64, previousError string) (int64, int64, string) {
	start, end, msg := l.bounds()
	if msg == "" {
		msg = previousError
	}
	if end < previous {
		msg = "persisted history is shorter than the recorded cursor"
	}
	return start, end, msg
}

// A missing prefix must not be silently relabelled as a verified rotation.
func (l *streamLog) restoreBounds(oldStart, oldEnd int64, oldError string) (int64, int64, string) {
	start, end, msg := l.snapshotBounds(oldEnd, oldError)
	if start > oldStart && msg == "" {
		msg = "persisted history starts after the recorded range"
	}
	if msg != "" {
		// Retain the last trusted bounds in storage if previously acknowledged bytes were lost.
		return oldStart, max(oldEnd, end), msg
	}
	return start, end, msg
}
func (l *streamLog) startLocked() int64 {
	start := l.end - int64(l.count)
	if len(l.segments) > 0 && l.segments[0].start < start {
		start = l.segments[0].start
	}
	return start
}
func (l *streamLog) read(ctx context.Context, cursor int64, limit int, wait time.Duration) (ReadResult, error) {
	if limit <= 0 {
		limit = 16 << 10
	}
	if limit > 32<<10 {
		limit = 32 << 10
	}
	if cursor < 0 {
		_, end, _ := l.bounds()
		cursor = end + cursor
		if cursor < 0 {
			cursor = 0
		}
	}
	if wait > 30*time.Second {
		wait = 30 * time.Second
	}
	deadline := time.Now().Add(wait)
	for {
		l.mu.Lock()
		if cursor != l.end || l.closed || l.detached || wait <= 0 || !time.Now().Before(deadline) {
			r, e := l.readLocked(cursor, limit)
			l.mu.Unlock()
			return r, e
		}
		changed := l.notify
		l.mu.Unlock()
		timer := time.NewTimer(time.Until(deadline))
		select {
		case <-ctx.Done():
			timer.Stop()
			return ReadResult{}, ctx.Err()
		case <-changed:
			timer.Stop()
		case <-timer.C:
			wait = 0
		}
	}
}

// copyRingLocked reads a slice entirely inside the hot window.
func (l *streamLog) copyRingLocked(dst []byte, off int) {
	if len(dst) == 0 {
		return
	}
	idx := (l.head - l.count + len(l.ring) + off) % len(l.ring)
	first := copy(dst, l.ring[idx:])
	copy(dst[first:], l.ring)
}
func (l *streamLog) readLocked(cursor int64, limit int) (ReadResult, error) {
	start := l.startLocked()
	r := ReadResult{Cursor: cursor, StartCursor: start, EndCursor: l.end, LogError: l.err}
	if cursor < start {
		cursor = start
		r.Gap = true
	}
	if cursor > l.end {
		return r, problem("INVALID_CURSOR", "cursor exceeds output end")
	}
	if int64(limit) > l.end-cursor {
		limit = int(l.end - cursor)
	}
	if limit == 0 {
		r.NextCursor = cursor
		return r, nil
	}
	data := make([]byte, limit)
	ringStart := l.end - int64(l.count)
	if cursor >= ringStart {
		l.copyRingLocked(data, int(cursor-ringStart))
	} else {
		offset := 0
		for _, seg := range l.segments {
			if cursor+int64(offset) >= seg.start+seg.size {
				continue
			}
			if cursor+int64(offset) < seg.start {
				r.Gap = true
				break
			}
			f, err := os.Open(seg.path)
			if err != nil {
				return r, err
			}
			n, err := f.ReadAt(data[offset:], cursor+int64(offset)-seg.start)
			_ = f.Close()
			offset += n
			if err != nil && err != io.EOF {
				return r, err
			}
			if offset == len(data) {
				break
			}
		}
		if offset < len(data) {
			at := cursor + int64(offset)
			if at >= ringStart && len(l.ring) != 0 {
				l.copyRingLocked(data[offset:], int(at-ringStart))
				offset = len(data)
			} else {
				r.Gap = true
				if offset == 0 {
					cursor = ringStart
					count := limit
					if int64(count) > l.end-cursor {
						count = int(l.end - cursor)
					}
					data = data[:count]
					l.copyRingLocked(data, 0)
					offset = count
				}
			}
		}
		data = data[:offset]
	}
	r.Data = data
	r.Text = strings.ToValidUTF8(string(data), "\ufffd")
	r.NextCursor = cursor + int64(len(data))
	r.Truncated = r.NextCursor < l.end
	return r, nil
}
func (l *streamLog) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	l.closed = true
	close(l.notify)
	return l.coolLocked()
}

// cool releases writer resources after an SSH attachment ends. A recoverable
// shell can continue writing later. Never discard the only copy on disk errors.
func (l *streamLog) cool() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.detached = true
	if !l.closed {
		close(l.notify)
		l.notify = make(chan struct{})
	}
	_ = l.coolLocked()
}

func (l *streamLog) attached() {
	l.mu.Lock()
	l.detached = false
	l.mu.Unlock()
}

func (l *streamLog) coolLocked() error {
	var err error
	if l.current != nil {
		err = l.current.Sync()
		closeErr := l.current.Close()
		l.current = nil
		if err == nil {
			err = closeErr
		}
		if err != nil {
			l.err = "history flush failed"
		}
	}
	if l.dir != "" && l.err == "" {
		l.ring = nil
		l.head, l.count = 0, 0
	}
	return err
}
