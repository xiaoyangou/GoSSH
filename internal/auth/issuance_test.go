package auth

import (
	"errors"
	"net/url"
	"testing"
)

type transientIssueStore struct {
	Store
	fail bool
}

func (s *transientIssueStore) PutBatch(v map[string][]byte) error {
	if s.fail {
		s.fail = false
		return errors.New("temporary storage failure")
	}
	return s.Store.PutBatch(v)
}

func TestIssuanceRetryAfterStorageFailure(t *testing.T) {
	e := newEnv(t, true)
	id, secret := e.register(t, false)
	s := &transientIssueStore{Store: e.m.store, fail: true}
	e.m.store = s
	code := tokenValues(id, e.authorizeCode(t, id))
	status(t, e.tokenCall(code, secret), 503)
	if entries, _ := s.List("family/"); len(entries) != 0 {
		t.Fatal("orphan family")
	}
	r := e.tokenCall(code, secret)
	status(t, r, 200)
	data := decode(t, r)
	status(t, e.tokenCall(code, secret), 400)
	v := url.Values{"client_id": {id}, "grant_type": {"refresh_token"}, "refresh_token": {data["refresh_token"].(string)}, "resource": {"https://gateway.example/mcp"}}
	s.fail = true
	status(t, e.tokenCall(v, secret), 503)
	r = e.tokenCall(v, secret)
	status(t, r, 200)
	access := decode(t, r)["access_token"].(string)
	if _, err := e.m.AuthenticateToken(access); err != nil {
		t.Fatal(err)
	}
	status(t, e.tokenCall(v, secret), 400)
	if _, err := e.m.AuthenticateToken(access); err == nil {
		t.Fatal("replayed refresh did not revoke family")
	}
}
