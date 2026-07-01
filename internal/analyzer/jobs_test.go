package analyzer

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"charon/internal/config"
	"charon/internal/store"
)

func TestJobQueueClaimsQueuedAndExpiredJobs(t *testing.T) {
	ctx := context.Background()
	st := openAnalyzerStore(t, ctx)
	defer st.Close()
	now := time.Date(2026, 6, 28, 17, 0, 0, 0, time.UTC)
	queue := JobQueue{Store: st, Now: func() time.Time { return now }}
	if err := queue.Enqueue(ctx, AnalysisRequest{SessionID: "s1", Model: "model"}); err != nil {
		t.Fatalf("Enqueue() error = %v", err)
	}
	job, ok, err := queue.Claim(ctx, "worker-1", time.Minute)
	if err != nil {
		t.Fatalf("Claim() error = %v", err)
	}
	if !ok || job.Request.SessionID != "s1" {
		t.Fatalf("Claim() = %#v, %v", job, ok)
	}
	if _, ok, err := queue.Claim(ctx, "worker-2", time.Minute); err != nil || ok {
		t.Fatalf("second Claim() = ok %v err %v", ok, err)
	}

	queue.Now = func() time.Time { return now.Add(2 * time.Minute) }
	job, ok, err = queue.Claim(ctx, "worker-2", time.Minute)
	if err != nil {
		t.Fatalf("expired Claim() error = %v", err)
	}
	if !ok || job.Row.Attempts != 2 {
		t.Fatalf("expired Claim() = %#v, %v", job, ok)
	}
}

func TestWorkerPersistsCompletionToStore(t *testing.T) {
	ctx := context.Background()
	st := openAnalyzerStore(t, ctx)
	defer st.Close()
	insertAnalyzerSession(t, ctx, st, "s1")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"{\"summary\":\"ok\",\"risk_level\":\"low\",\"confidence\":\"high\",\"sensitive_data_observed\":\"none\",\"findings\":[]}"}}]}`))
	}))
	defer server.Close()

	summaryPath := filepath.Join(t.TempDir(), "summary.json")
	queue := JobQueue{Store: st}
	if err := queue.Enqueue(ctx, AnalysisRequest{SessionID: "s1", Model: "model", SummaryPath: summaryPath}); err != nil {
		t.Fatalf("Enqueue() error = %v", err)
	}
	worker := Worker{
		Queue:    queue,
		Client:   OpenAICompatibleClient{BaseURL: server.URL},
		Logger:   StoreLogger{Store: st},
		Sink:     StoreSink{Store: st},
		WorkerID: "worker-1",
	}
	ran, err := worker.RunOnce(ctx)
	if err != nil {
		t.Fatalf("RunOnce() error = %v", err)
	}
	if !ran {
		t.Fatal("RunOnce() ran = false")
	}
	if _, err := os.Stat(summaryPath); err != nil {
		t.Fatalf("summary sidecar was not written: %v", err)
	}
	session, err := st.GetSession(ctx, "s1")
	if err != nil {
		t.Fatalf("GetSession() error = %v", err)
	}
	if session.RiskLevel.String != RiskLow.String() || session.Confidence.String != "high" {
		t.Fatalf("session analysis = risk %#v confidence %#v", session.RiskLevel, session.Confidence)
	}
	events, err := st.ListAnalyzerEvents(ctx, 10)
	if err != nil {
		t.Fatalf("ListAnalyzerEvents() error = %v", err)
	}
	if len(events) != 1 || events[0].Event != "analysis_completed" {
		t.Fatalf("events = %#v", events)
	}
}

func TestWorkerEnqueuesRequesterInvestigationAfterSessionAnalysis(t *testing.T) {
	ctx := context.Background()
	st := openAnalyzerStore(t, ctx)
	defer st.Close()
	insertCorrelationSession(t, ctx, st, "s1", "alice", "SHA256:key-a", "2026-06-28T17:00:00Z")
	insertCorrelationSession(t, ctx, st, "s2", "alice", "SHA256:key-a", "2026-06-28T17:01:00Z")
	if err := st.UpsertSessionSummary(ctx, store.UpsertSessionSummaryParams{
		SessionID:   "s1",
		SummaryJson: `{"summary":"listed files"}`,
		FactsJson:   `{"commands":["ls"]}`,
		CreatedAt:   "2026-06-28T17:02:00Z",
	}); err != nil {
		t.Fatalf("UpsertSessionSummary() error = %v", err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"{\"summary\":\"ok\",\"risk_level\":\"low\",\"confidence\":\"high\",\"sensitive_data_observed\":\"none\",\"findings\":[]}"}}]}`))
	}))
	defer server.Close()

	queue := JobQueue{Store: st}
	if err := queue.Enqueue(ctx, AnalysisRequest{
		SessionID:            "s2",
		Username:             "alice",
		PublicKeyFingerprint: "SHA256:key-a",
		Scope:                ScopeSession,
		EndedAt:              "2026-06-28T17:03:00Z",
		SummaryPath:          filepath.Join(t.TempDir(), "s2.summary.json"),
	}); err != nil {
		t.Fatalf("Enqueue() error = %v", err)
	}
	cfg := config.Defaults()
	cfg.Analysis.Enabled = true
	cfg.Correlation.Enabled = true
	worker := Worker{
		Queue:       queue,
		Client:      OpenAICompatibleClient{BaseURL: server.URL},
		Logger:      StoreLogger{Store: st},
		Sink:        StoreSink{Store: st},
		WorkerID:    "worker-1",
		Analysis:    cfg.Analysis,
		Correlation: cfg.Correlation,
	}
	ran, err := worker.RunOnce(ctx)
	if err != nil {
		t.Fatalf("RunOnce() error = %v", err)
	}
	if !ran {
		t.Fatal("RunOnce() ran = false")
	}
	job, ok, err := queue.Claim(ctx, "worker-2", time.Minute)
	if err != nil {
		t.Fatalf("Claim(requester) error = %v", err)
	}
	if !ok {
		t.Fatal("Claim(requester) ok = false")
	}
	if job.Request.Scope != ScopeRequesterInvestigation {
		t.Fatalf("Scope = %q", job.Request.Scope)
	}
	if len(job.Request.SessionSummaries) != 2 {
		t.Fatalf("SessionSummaries = %#v", job.Request.SessionSummaries)
	}
}

func TestWorkerFailsJobOnProviderError(t *testing.T) {
	ctx := context.Background()
	st := openAnalyzerStore(t, ctx)
	defer st.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "provider unavailable", http.StatusBadGateway)
	}))
	defer server.Close()

	summaryPath := filepath.Join(t.TempDir(), "summary.json")
	queue := JobQueue{Store: st}
	if err := queue.Enqueue(ctx, AnalysisRequest{SessionID: "s1", Model: "model", SummaryPath: summaryPath}); err != nil {
		t.Fatalf("Enqueue() error = %v", err)
	}
	worker := Worker{
		Queue:    queue,
		Client:   OpenAICompatibleClient{BaseURL: server.URL},
		Logger:   StoreLogger{Store: st},
		WorkerID: "worker-1",
	}
	ran, err := worker.RunOnce(ctx)
	if err != nil {
		t.Fatalf("RunOnce() error = %v", err)
	}
	if !ran {
		t.Fatal("RunOnce() ran = false")
	}
	body, err := os.ReadFile(summaryPath + ".error.json")
	if err != nil {
		t.Fatalf("ReadFile(error sidecar) error = %v", err)
	}
	if !strings.Contains(string(body), "status 502") {
		t.Fatalf("error sidecar = %s", body)
	}
	row, err := st.ClaimAnalysisJob(ctx, store.ClaimAnalysisJobParams{
		WorkerID:    sql.NullString{String: "worker-2", Valid: true},
		LockedUntil: sql.NullString{String: "2026-06-28T18:00:00Z", Valid: true},
		UpdatedAt:   "2026-06-28T18:00:00Z",
		ClaimNow:    time.Now().UTC().Add(10 * time.Minute).Format(time.RFC3339Nano),
	})
	if err != nil {
		t.Fatalf("ClaimAnalysisJob(retry) error = %v", err)
	}
	if row.Attempts != 2 {
		t.Fatalf("Attempts = %d", row.Attempts)
	}
}

func TestStoreSinkUpdatesRequesterInvestigation(t *testing.T) {
	ctx := context.Background()
	st := openAnalyzerStore(t, ctx)
	defer st.Close()

	err := st.InsertRequesterInvestigation(ctx, store.InsertRequesterInvestigationParams{
		ID:                   "s1-requester",
		LookbackStart:        "2026-06-28T00:00:00Z",
		LookbackEnd:          "2026-06-28T17:00:00Z",
		SourceSessionIdsJson: `["s1"]`,
		SummaryJson:          `{"status":"queued"}`,
		CreatedAt:            "2026-06-28T17:00:00Z",
	})
	if err != nil {
		t.Fatalf("InsertRequesterInvestigation() error = %v", err)
	}
	sink := StoreSink{Store: st}
	err = sink.SaveAnalysisResult(ctx, AnalysisRequest{
		SessionID: "s1-requester",
		Scope:     ScopeRequesterInvestigation,
	}, AnalysisResult{
		Summary:    "clustered behavior",
		RiskLevel:  RiskHigh,
		Confidence: "high",
	})
	if err != nil {
		t.Fatalf("SaveAnalysisResult() error = %v", err)
	}
	summaryJSON, err := st.RequesterInvestigationSummary(ctx, "s1-requester")
	if err != nil {
		t.Fatalf("RequesterInvestigationSummary() error = %v", err)
	}
	if !strings.Contains(summaryJSON, "clustered behavior") {
		t.Fatalf("summary_json = %s", summaryJSON)
	}
}

func openAnalyzerStore(t *testing.T, ctx context.Context) *store.Store {
	t.Helper()
	st, err := store.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("store.Open() error = %v", err)
	}
	return st
}

func insertAnalyzerSession(t *testing.T, ctx context.Context, st *store.Store, id string) {
	t.Helper()
	err := st.CreateSession(ctx, store.CreateSessionParams{
		ID:           id,
		Username:     "alice",
		AuthMethod:   "password",
		UpstreamAddr: "upstream:22",
		StartedAt:    "2026-06-28T17:00:00Z",
		RawLogPath:   "/logs/" + id,
	})
	if err != nil {
		t.Fatalf("CreateSession(%s) error = %v", id, err)
	}
}
