package service

import (
	"context"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"cloudssh/internal/sshcore"
)

type readWindow func(int64, int, time.Duration) (sshcore.ReadResult, error)

// Text consumers cannot carry a decoder across tool calls. Keep the raw log,
// WebSocket, and download paths byte-exact. For a limit smaller than a single
// complete character we return that character so a caller can always advance.
func readTextWindow(in Input, read readWindow) (sshcore.ReadResult, error) {
	limit := readLimit(in.Limit)
	wait := boundedWait(in.WaitMS)
	deadline := time.Now().Add(wait)
	for {
		r, err := read(in.Cursor, max(limit, utf8.UTFMax), wait)
		if err != nil {
			return sshcore.ReadResult{}, err
		}
		textPage(&r, limit, in.Tail)
		if !r.UTF8Pending || r.NextCursor != in.Cursor || time.Until(deadline) <= 0 {
			return r, nil
		}
		// An SSH packet may end inside a rune. Wait for the continuation rather
		// than repeatedly reading the same prefix, bounded by the original wait.
		more, err := read(r.EndCursor, utf8.UTFMax, time.Until(deadline))
		if err != nil {
			return sshcore.ReadResult{}, err
		}
		if more.EndCursor == r.EndCursor && more.State == r.State {
			return r, nil
		}
		wait = max(time.Until(deadline), 0)
	}
}

func textPage(r *sshcore.ReadResult, limit int, tail bool) {
	data := r.Data
	r.Data = nil
	if len(data) <= limit && utf8.Valid(data) {
		r.Text = string(data)
		return
	}
	base := r.NextCursor - int64(len(data))
	start := 0
	if tail || r.Gap {
		for start < len(data) && start < utf8.UTFMax-1 && !utf8.RuneStart(data[start]) {
			start++
		}
	}
	end := min(limit, len(data))
	if start == 0 && len(data) > end {
		if !utf8.FullRune(data) {
			// Even the lookahead is only a prefix of the first character.
			end = len(data)
		} else {
			_, width := utf8.DecodeRune(data)
			end = max(width, end)
		}
	}
	end = max(start, end)
	// Check only the suffix. Invalid bytes in the interior retain the existing
	// replacement policy. An incomplete final byte sequence on a closed stream
	// must be consumed, otherwise readers would get stuck forever.
	live := r.State == "connected" || r.State == "running" || r.State == "connecting" || r.State == "queued" || r.State == "reconnecting"
	if base+int64(end) < r.EndCursor || live {
		for i := end - 1; i >= start && end-i < utf8.UTFMax; i-- {
			if !utf8.RuneStart(data[i]) {
				continue
			}
			if !utf8.FullRune(data[i:end]) {
				if i == 0 && utf8.FullRune(data) {
					// Lookahead proves an invalid leading byte. Consume it
					// rather than returning an empty page at the same cursor.
					break
				}
				r.UTF8Pending = base+int64(end) == r.EndCursor
				end = i
			}
			break
		}
	}
	r.Text = strings.ToValidUTF8(string(data[start:end]), "\uFFFD")
	r.NextCursor = base + int64(end)
	r.Truncated = r.NextCursor < r.EndCursor
}

// Keep a usable job ID even if a separate log read fails after submission.
func (a *App) execOutput(ctx context.Context, j sshcore.JobInfo, limit int) map[string]any {
	out := map[string]any{"job_id": j.ID, "host_id": j.HostID, "state": j.State, "exit_code": j.ExitCode, "duration_ms": j.DurationMS, "queue_ms": j.QueueMS, "elapsed_ms": j.ElapsedMS, "cancel_verified": j.CancelVerified}
	if j.Error != "" {
		out["job_error"] = errorInfo(errors.New(j.Error)).Message
	}
	truncated := false
	for _, stream := range []string{"stdout", "stderr"} {
		r, err := readTextWindow(Input{Limit: limit}, func(cursor int64, n int, wait time.Duration) (sshcore.ReadResult, error) {
			return a.SSH.ReadJob(ctx, j.ID, stream, cursor, n, wait)
		})
		out[stream] = r.Text
		out[stream+"_cursor"] = r.NextCursor
		out[stream+"_truncated"] = r.Truncated
		if r.Gap {
			out[stream+"_gap"] = true
			out[stream+"_start"] = r.StartCursor
		}
		if r.UTF8Pending {
			out[stream+"_utf8_pending"] = true
		}
		issue := r.LogError
		if issue == "" {
			if stream == "stdout" {
				issue = j.StdoutLogError
			} else {
				issue = j.StderrLogError
			}
		}
		if err != nil {
			issue = "output read failed; inspect jobs status and read using job_id"
		}
		if issue != "" {
			out[stream+"_log_error"] = issue
		}
		truncated = truncated || r.Truncated || r.Gap || issue != ""
	}
	out["truncated"] = truncated
	return out
}
