// Package store provides the bounded SQLite metadata store. Secrets are encrypted
// by callers before persistence; database, WAL and directory permissions are private.
package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

type Store struct {
	db *sql.DB
	mu sync.Mutex
}

func Open(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	f.Close()
	if err = os.Chmod(path, 0600); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	for _, q := range []string{"PRAGMA journal_mode=WAL", "PRAGMA synchronous=FULL", "PRAGMA busy_timeout=5000", "PRAGMA cache_size=-512", "PRAGMA mmap_size=0", "PRAGMA temp_store=MEMORY", "PRAGMA foreign_keys=ON", `CREATE TABLE IF NOT EXISTS kv (kind TEXT NOT NULL, id TEXT NOT NULL, value BLOB NOT NULL, updated INTEGER NOT NULL, PRIMARY KEY(kind,id)) WITHOUT ROWID`, `CREATE TABLE IF NOT EXISTS audit (seq INTEGER PRIMARY KEY AUTOINCREMENT, time TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, host TEXT NOT NULL, result TEXT NOT NULL)`} {
		if _, err = db.Exec(q); err != nil {
			db.Close()
			return nil, err
		}
	}
	return &Store{db: db}, nil
}
func (s *Store) Close() error { return s.db.Close() }
func (s *Store) Put(kind, id string, v any) error {
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	return s.PutRaw(kind, id, b)
}
func (s *Store) PutRaw(kind, id string, b []byte) error {
	if len(b) > 4<<20 {
		return errors.New("metadata exceeds 4 MiB")
	}
	_, e := s.db.Exec(`INSERT INTO kv(kind,id,value,updated) VALUES(?,?,?,?) ON CONFLICT(kind,id) DO UPDATE SET value=excluded.value,updated=excluded.updated`, kind, id, b, time.Now().Unix())
	return e
}
func (s *Store) GetRaw(kind, id string) ([]byte, error) {
	var b []byte
	e := s.db.QueryRow(`SELECT value FROM kv WHERE kind=? AND id=?`, kind, id).Scan(&b)
	if e == sql.ErrNoRows {
		return nil, nil
	}
	return b, e
}
func (s *Store) Get(kind, id string, v any) error {
	b, e := s.GetRaw(kind, id)
	if e != nil {
		return e
	}
	if b == nil {
		return os.ErrNotExist
	}
	return json.Unmarshal(b, v)
}
func (s *Store) Delete(kind, id string) error {
	// Older versions wrote a separate retry edge keyed by the child ID.
	if kind == "jobs" {
		_, err := s.db.Exec("DELETE FROM kv WHERE id=? AND kind IN ('jobs','job_retry')", id)
		return err
	}
	_, e := s.db.Exec(`DELETE FROM kv WHERE kind=? AND id=?`, kind, id)
	return e
}
func (s *Store) List(kind string) ([]json.RawMessage, error) { return s.Page(kind, 0, 10000) }
func (s *Store) Page(kind string, offset, limit int) ([]json.RawMessage, error) {
	if offset < 0 {
		offset = 0
	}
	if limit < 1 || limit > 10000 {
		limit = 1000
	}
	rows, e := s.db.Query(`SELECT value FROM kv WHERE kind=? ORDER BY id LIMIT ? OFFSET ?`, kind, limit, offset)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []json.RawMessage{}
	for rows.Next() {
		var b []byte
		if e = rows.Scan(&b); e != nil {
			return nil, e
		}
		out = append(out, b)
	}
	return out, rows.Err()
}
func (s *Store) Count(kind string) int {
	var n int
	s.db.QueryRow(`SELECT COUNT(*) FROM kv WHERE kind=?`, kind).Scan(&n)
	return n
}

type Namespace struct {
	S    *Store
	Kind string
}

func (n Namespace) Get(key string) ([]byte, error)     { return n.S.GetRaw(n.Kind, key) }
func (n Namespace) Put(key string, value []byte) error { return n.S.PutRaw(n.Kind, key, value) }

// PutBatch consumes the previous OAuth grant and issues its replacements in
// one SQLite commit. A failed write cannot leave a consumed grant behind.
func (n Namespace) PutBatch(values map[string][]byte) error {
	tx, err := n.S.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := time.Now().Unix()
	for k, b := range values {
		if len(b) > 4<<20 {
			return errors.New("metadata exceeds 4 MiB")
		}
		if _, err = tx.Exec(`INSERT INTO kv(kind,id,value,updated) VALUES(?,?,?,?) ON CONFLICT(kind,id) DO UPDATE SET value=excluded.value,updated=excluded.updated`, n.Kind, k, b, now); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// CountPrefix only examines keys, avoiding thousands of token allocations.
func (n Namespace) CountPrefix(prefix string) (int, error) {
	var total int
	err := n.S.db.QueryRow("SELECT count(*) FROM kv WHERE kind=? AND substr(id,1,?)=?", n.Kind, len(prefix), prefix).Scan(&total)
	return total, err
}
func (n Namespace) Delete(key string) error { return n.S.Delete(n.Kind, key) }
func (n Namespace) List(prefix string) (map[string][]byte, error) {
	rows, e := n.S.db.Query(`SELECT id,value FROM kv WHERE kind=? AND substr(id,1,?)=? ORDER BY id LIMIT 10000`, n.Kind, len(prefix), prefix)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := map[string][]byte{}
	for rows.Next() {
		var k string
		var b []byte
		if e = rows.Scan(&k, &b); e != nil {
			return nil, e
		}
		out[k] = b
	}
	return out, rows.Err()
}

type Event struct {
	Seq    int64  `json:"seq"`
	Time   string `json:"time"`
	Actor  string `json:"actor"`
	Action string `json:"action"`
	Host   string `json:"host"`
	Result string `json:"result"`
}

func (s *Store) Audit(actor, action, host, result string) error { // Never pass commands, credentials, URLs or payload bodies here.
	if len(result) > 200 {
		result = result[:200]
	}
	_, e := s.db.Exec(`INSERT INTO audit(time,actor,action,host,result) VALUES(?,?,?,?,?)`, time.Now().UTC().Format(time.RFC3339Nano), actor, action, host, result)
	return e
}
func (s *Store) AuditPage(cursor int64, limit int) ([]Event, error) {
	if limit < 1 || limit > 500 {
		limit = 100
	}
	rows, e := s.db.Query(`SELECT seq,time,actor,action,host,result FROM audit WHERE seq>? ORDER BY seq DESC LIMIT ?`, cursor, limit)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []Event{}
	for rows.Next() {
		var x Event
		if e = rows.Scan(&x.Seq, &x.Time, &x.Actor, &x.Action, &x.Host, &x.Result); e != nil {
			return nil, e
		}
		out = append(out, x)
	}
	return out, rows.Err()
}
func (s *Store) PruneAudit(days int, maxRows int) error {
	if days < 1 {
		days = 30
	}
	if maxRows < 100 {
		maxRows = 100000
	}
	_, e := s.db.Exec(`DELETE FROM audit WHERE seq < COALESCE((SELECT seq FROM audit ORDER BY seq DESC LIMIT 1 OFFSET ?),0) OR time < ?`, maxRows, time.Now().Add(-time.Duration(days)*24*time.Hour).UTC().Format(time.RFC3339))
	return e
}
func (s *Store) Backup(destination string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, e := os.Stat(destination); e == nil {
		return errors.New("backup exists")
	}
	_, e := s.db.Exec("VACUUM INTO '" + strings.ReplaceAll(destination, "'", "''") + "'")
	if e == nil {
		e = os.Chmod(destination, 0600)
	}
	return e
}

// ReplaceEncrypted atomically rewrites a complete namespace during key rotation.
func (s *Store) ReplaceEncrypted(kind string, updates map[string][]byte) error {
	tx, e := s.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	for id, b := range updates {
		if _, e = tx.Exec(`UPDATE kv SET value=?,updated=? WHERE kind=? AND id=?`, b, time.Now().Unix(), kind, id); e != nil {
			return fmt.Errorf("rotate %s: %w", id, e)
		}
	}
	return tx.Commit()
}
