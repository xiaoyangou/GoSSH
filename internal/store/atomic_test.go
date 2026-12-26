package store

import (
	"path/filepath"
	"testing"
)

func TestNamespaceBatchRollback(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	n := Namespace{S: db, Kind: "auth"}
	if err = n.Put("code/old", []byte("valid")); err != nil {
		t.Fatal(err)
	}
	// Reject the second write independent of Go's randomized map order.
	if _, err = db.db.Exec(`CREATE TRIGGER fail_next BEFORE INSERT ON kv WHEN EXISTS(SELECT 1 FROM kv WHERE kind='auth' AND value!=CAST('valid' AS BLOB)) BEGIN SELECT RAISE(ABORT,'temporary failure'); END;`); err != nil {
		t.Fatal(err)
	}
	v := map[string][]byte{"code/old": []byte("consumed"), "access/current": []byte("new"), "refresh/current": []byte("new")}
	if n.PutBatch(v) == nil {
		t.Fatal("expected write failure")
	}
	if b, err := n.Get("code/old"); err != nil || string(b) != "valid" || db.Count("auth") != 1 {
		t.Fatal("partial commit")
	}
	if _, err = db.db.Exec("DROP TRIGGER fail_next"); err != nil {
		t.Fatal(err)
	}
	if err = n.PutBatch(v); err != nil {
		t.Fatal(err)
	}
	if total, err := n.CountPrefix("refresh/"); err != nil || total != 1 || db.Count("auth") != 3 {
		t.Fatal(total, err)
	}
}
