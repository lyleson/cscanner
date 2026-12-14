package audit

// Reading the trail.
//
// The trail is append-only, so a read is a scan, not a query: this package walks
// the file backwards from the newest record and stops at the caller's limit. A
// record is never returned out of order, and nothing here rewrites or removes a
// line.
//
// Retention is a rule, not a code path: the server keeps every record it ever
// wrote and never deletes, truncates or rewrites one (SECURITY.md §3.4). Keeping
// a copy for at least a year and shipping it off the host is the operator's job
// (DEPLOYMENT.md §5); the size of the file is the operator's to manage, and this
// package gives a view of it rather than an edit.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

// Limits on one read. The view is for an operator reading a screen, not an
// export of the file, so it is bounded in both directions.
const (
	// DefaultLimit is how many records a read returns when the caller does not
	// choose.
	DefaultLimit = 100
	// MaxLimit is the most one read returns.
	MaxLimit = 1000
)

// RetentionPolicy is the rule the served view states beside the records. It is
// the same rule this package implements by never writing anything but an
// append, and the one DEPLOYMENT.md §5 gives the operator.
const RetentionPolicy = "the server appends and never deletes, truncates or rewrites a record; retain at least one year and ship a copy off the host"

// readBlock is how much of the trail one read decodes at a time, walking
// backwards from the newest record.
const readBlock = 64 << 10

// maxScanBytes bounds one scan, so a query that matches nothing still answers:
// past it the read reports the result as truncated rather than reading a trail
// of arbitrary size for a screen. It is a variable so a test can reach the
// boundary with a trail it can afford to write.
var maxScanBytes int64 = 64 << 20

// Query selects records from the trail. A zero field selects everything, and
// Since includes a record written at exactly that time.
type Query struct {
	Since   time.Time
	Actor   string
	Action  string
	Outcome string
	// Limit is how many records to return, newest first. Zero uses
	// DefaultLimit; anything above MaxLimit is MaxLimit.
	Limit int
}

func (q Query) limit() int {
	switch {
	case q.Limit <= 0:
		return DefaultLimit
	case q.Limit > MaxLimit:
		return MaxLimit
	default:
		return q.Limit
	}
}

// matches reports whether one record is in the query.
func (q Query) matches(ev Event) bool {
	if !q.Since.IsZero() && ev.Time.Before(q.Since) {
		return false
	}
	if q.Actor != "" && !strings.EqualFold(ev.Actor, q.Actor) {
		return false
	}
	if q.Action != "" && !strings.EqualFold(ev.Action, q.Action) {
		return false
	}
	if q.Outcome != "" && !strings.EqualFold(ev.Outcome, q.Outcome) {
		return false
	}
	return true
}

// Result is what one read found. Events are newest first. Damaged counts lines
// that did not parse, which a torn write after a crash leaves behind; they are
// reported rather than silently dropped. Truncated reports that the scan stopped
// at its size bound before reaching the oldest record, so an operator knows the
// answer is not the whole trail.
type Result struct {
	Events    []Event
	Damaged   int
	Truncated bool
}

// Read returns the newest records that match q. A trail with no file yet reads
// as empty rather than as an error, because a server that has recorded nothing
// has nothing to show.
func (l *Log) Read(q Query) (Result, error) {
	if l == nil || l.path == "" {
		return Result{Events: []Event{}}, nil
	}
	limit := q.limit()

	// The lock is held for the scan so a record is never read half-written. A
	// write waits at most for one scan, which is bounded by maxScanBytes.
	l.mu.Lock()
	defer l.mu.Unlock()

	f, err := os.Open(l.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Result{Events: []Event{}}, nil
		}
		return Result{}, fmt.Errorf("reading %s: %w", l.path, err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return Result{}, fmt.Errorf("sizing %s: %w", l.path, err)
	}

	out := Result{Events: make([]Event, 0, limit)}
	pos := info.Size()
	var carry []byte
	var scanned int64
	buf := make([]byte, readBlock)
	for pos > 0 && len(out.Events) < limit {
		budget := maxScanBytes - scanned
		if budget <= 0 {
			// More of the trail is unread, so the answer is not the whole of it.
			out.Truncated = true
			break
		}
		n := int64(readBlock)
		if n > pos {
			n = pos
		}
		if n > budget {
			n = budget
		}
		pos -= n
		if _, err := f.ReadAt(buf[:n], pos); err != nil && !errors.Is(err, io.EOF) {
			return Result{}, fmt.Errorf("reading %s: %w", l.path, err)
		}
		scanned += n

		// carry is the beginning of a line whose end was in the block read
		// before this one, so joining it here restores the whole line.
		chunk := append(append([]byte(nil), buf[:n]...), carry...)
		lines := bytes.Split(chunk, []byte("\n"))
		if pos > 0 {
			carry = lines[0]
			lines = lines[1:]
		} else {
			carry = nil
		}
		// Within the block the newest line is the last one.
		for i := len(lines) - 1; i >= 0 && len(out.Events) < limit; i-- {
			line := bytes.TrimSpace(lines[i])
			if len(line) == 0 {
				continue
			}
			var ev Event
			if err := json.Unmarshal(line, &ev); err != nil {
				out.Damaged++
				continue
			}
			if !q.matches(ev) {
				continue
			}
			out.Events = append(out.Events, ev)
		}
	}
	return out, nil
}

// Span reports the oldest record the trail holds, which a view shows so an
// operator can see how far back it reaches. It reports false when the trail is
// empty or its first line cannot be read.
func (l *Log) Span() (time.Time, bool) {
	if l == nil || l.path == "" {
		return time.Time{}, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	f, err := os.Open(l.path)
	if err != nil {
		return time.Time{}, false
	}
	defer f.Close()
	buf := make([]byte, readBlock)
	n, err := f.Read(buf)
	if n == 0 && err != nil {
		return time.Time{}, false
	}
	for _, line := range bytes.Split(buf[:n], []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var ev Event
		if err := json.Unmarshal(line, &ev); err != nil {
			// A damaged first line is not the oldest record; the caller is told
			// the age is unknown rather than given a wrong time.
			return time.Time{}, false
		}
		return ev.Time, !ev.Time.IsZero()
	}
	return time.Time{}, false
}
