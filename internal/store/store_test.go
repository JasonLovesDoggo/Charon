package store

import (
	"context"
	"database/sql"
	"testing"
)

func TestStoreCreatesAndReadsSession(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t, ctx)
	defer st.Close()

	err := st.CreateSession(ctx, CreateSessionParams{
		ID:           "s1",
		Username:     "alice",
		AuthMethod:   "publickey",
		UpstreamAddr: "upstream:22",
		StartedAt:    "2026-06-28T17:00:00Z",
		RawLogPath:   "/logs/alice/s1.raw",
		PublicKeyFingerprint: sql.NullString{
			String: "SHA256:key-a",
			Valid:  true,
		},
	})
	if err != nil {
		t.Fatalf("CreateSession() error = %v", err)
	}

	session, err := st.GetSession(ctx, "s1")
	if err != nil {
		t.Fatalf("GetSession() error = %v", err)
	}
	if session.Username != "alice" {
		t.Fatalf("Username = %q", session.Username)
	}
}

func TestCorrelationCandidatesUnionUsernameAndFingerprint(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t, ctx)
	defer st.Close()

	insertTestSession(t, ctx, st, "s1", "alice", "SHA256:key-a", "2026-06-28T17:00:00Z")
	insertTestSession(t, ctx, st, "s2", "alice", "SHA256:key-b", "2026-06-28T17:01:00Z")
	insertTestSession(t, ctx, st, "s3", "bob", "SHA256:key-a", "2026-06-28T17:02:00Z")
	insertTestSession(t, ctx, st, "s4", "mallory", "SHA256:key-x", "2026-06-28T17:03:00Z")

	got, err := st.ListCorrelationCandidates(ctx, ListCorrelationCandidatesParams{
		LookbackStart:        "2026-06-28T00:00:00Z",
		Username:             "alice",
		PublicKeyFingerprint: "SHA256:key-a",
		RowLimit:             10,
	})
	if err != nil {
		t.Fatalf("ListCorrelationCandidates() error = %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("len(got) = %d: %#v", len(got), got)
	}
	seen := map[string]bool{}
	for _, session := range got {
		seen[session.ID] = true
	}
	for _, id := range []string{"s1", "s2", "s3"} {
		if !seen[id] {
			t.Fatalf("missing candidate %s in %#v", id, got)
		}
	}
	if seen["s4"] {
		t.Fatalf("unexpected candidate s4 in %#v", got)
	}
}

func openTestStore(t *testing.T, ctx context.Context) *Store {
	t.Helper()
	st, err := Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	return st
}

func insertTestSession(t *testing.T, ctx context.Context, st *Store, id string, username string, fingerprint string, startedAt string) {
	t.Helper()
	err := st.CreateSession(ctx, CreateSessionParams{
		ID:           id,
		Username:     username,
		AuthMethod:   "publickey",
		UpstreamAddr: "upstream:22",
		StartedAt:    startedAt,
		RawLogPath:   "/logs/" + id,
		PublicKeyFingerprint: sql.NullString{
			String: fingerprint,
			Valid:  true,
		},
	})
	if err != nil {
		t.Fatalf("CreateSession(%s) error = %v", id, err)
	}
}
