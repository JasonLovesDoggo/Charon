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

func TestStorePersistsAnalyzerEvents(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t, ctx)
	defer st.Close()

	err := st.InsertAnalyzerEvent(ctx, InsertAnalyzerEventParams{
		SessionID: sql.NullString{String: "s1", Valid: true},
		Event:     "analysis_backpressure",
		QueueDepth: sql.NullInt64{
			Int64: 32,
			Valid: true,
		},
		QueueSize: sql.NullInt64{
			Int64: 32,
			Valid: true,
		},
		Workers: sql.NullInt64{
			Int64: 1,
			Valid: true,
		},
		PayloadJson: `{"recommendation":"increase_workers"}`,
		CreatedAt:   "2026-06-28T17:00:00Z",
	})
	if err != nil {
		t.Fatalf("InsertAnalyzerEvent() error = %v", err)
	}

	events, err := st.ListAnalyzerEvents(ctx, 10)
	if err != nil {
		t.Fatalf("ListAnalyzerEvents() error = %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("len(events) = %d", len(events))
	}
	event := events[0]
	if event.Event != "analysis_backpressure" {
		t.Fatalf("Event = %q", event.Event)
	}
	if event.QueueDepth.Int64 != 32 || !event.QueueDepth.Valid {
		t.Fatalf("QueueDepth = %#v", event.QueueDepth)
	}
	if event.PayloadJson != `{"recommendation":"increase_workers"}` {
		t.Fatalf("PayloadJson = %q", event.PayloadJson)
	}
}

func TestCorrelationSummariesUseRequesterJoinKeys(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t, ctx)
	defer st.Close()

	insertTestSession(t, ctx, st, "s1", "alice", "SHA256:key-a", "2026-06-28T17:00:00Z")
	insertTestSession(t, ctx, st, "s2", "alice", "SHA256:key-b", "2026-06-28T17:01:00Z")
	insertTestSession(t, ctx, st, "s3", "bob", "SHA256:key-a", "2026-06-28T17:02:00Z")
	insertTestSession(t, ctx, st, "s4", "mallory", "SHA256:key-x", "2026-06-28T17:03:00Z")
	for _, id := range []string{"s1", "s2", "s3", "s4"} {
		err := st.UpsertSessionSummary(ctx, UpsertSessionSummaryParams{
			SessionID:   id,
			SummaryJson: `{"summary":"` + id + `"}`,
			FactsJson:   `{"commands":[]}`,
			CreatedAt:   "2026-06-28T17:10:00Z",
		})
		if err != nil {
			t.Fatalf("UpsertSessionSummary(%s) error = %v", id, err)
		}
	}

	got, err := st.ListCorrelationSummaries(ctx, ListCorrelationSummariesParams{
		LookbackStart:        "2026-06-28T00:00:00Z",
		Username:             "alice",
		PublicKeyFingerprint: "SHA256:key-a",
		RowLimit:             10,
	})
	if err != nil {
		t.Fatalf("ListCorrelationSummaries() error = %v", err)
	}
	seen := map[string]bool{}
	for _, row := range got {
		seen[row.SessionID] = true
	}
	for _, id := range []string{"s1", "s2", "s3"} {
		if !seen[id] {
			t.Fatalf("missing summary %s in %#v", id, got)
		}
	}
	if seen["s4"] {
		t.Fatalf("unexpected summary s4 in %#v", got)
	}
}

func TestInsertRequesterInvestigationJobIsIdempotent(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t, ctx)
	defer st.Close()

	investigation := InsertRequesterInvestigationParams{
		ID:                   "s1-requester",
		LookbackStart:        "2026-06-28T00:00:00Z",
		LookbackEnd:          "2026-06-28T17:00:00Z",
		SourceSessionIdsJson: `["s1"]`,
		SummaryJson:          `{"status":"queued"}`,
		CreatedAt:            "2026-06-28T17:00:00Z",
	}
	job := InsertAnalysisJobParams{
		ID:          "requester_investigation:s1-requester",
		Scope:       "requester_investigation",
		SessionID:   "s1-requester",
		RequestJson: `{"scope":"requester_investigation","session_id":"s1-requester"}`,
		MaxAttempts: 5,
		NextRunAt:   "2026-06-28T17:00:00Z",
		CreatedAt:   "2026-06-28T17:00:00Z",
		UpdatedAt:   "2026-06-28T17:00:00Z",
	}
	for range 2 {
		if err := st.InsertRequesterInvestigationJob(ctx, investigation, job); err != nil {
			t.Fatalf("InsertRequesterInvestigationJob() error = %v", err)
		}
	}

	count, err := st.CountAnalysisJobsByScope(ctx, "requester_investigation")
	if err != nil {
		t.Fatalf("CountAnalysisJobsByScope() error = %v", err)
	}
	if count != 1 {
		t.Fatalf("requester job count = %d, want 1", count)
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
