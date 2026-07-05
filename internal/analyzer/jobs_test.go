package analyzer

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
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
		writeChatCompletion(t, w, AnalysisResult{
			Summary:               "ok",
			RiskLevel:             RiskLow,
			Confidence:            "high",
			SensitiveDataObserved: "none",
			Narrative:             "The session listed files and checked the working directory. No rule findings were triggered, so it looks routine.",
			NotableCommands: []NotableCommand{
				{Command: "ls -la", Reason: "mundane directory inspection"},
			},
			Categories:         []string{"discovery"},
			AttackTechniques:   []string{},
			RecommendedActions: []string{"no action needed"},
			Findings:           []Finding{},
		})
	}))
	defer server.Close()

	summaryPath := filepath.Join(t.TempDir(), "summary.json")
	var logBuf bytes.Buffer
	queue := JobQueue{Store: st}
	if err := queue.Enqueue(ctx, AnalysisRequest{SessionID: "s1", Model: "model", SummaryPath: summaryPath}); err != nil {
		t.Fatalf("Enqueue() error = %v", err)
	}
	worker := Worker{
		Queue:    queue,
		Client:   OpenAICompatibleClient{BaseURL: server.URL},
		Logger:   StoreLogger{Store: st},
		Sink:     StoreSink{Store: st},
		Log:      slog.New(slog.NewJSONHandler(&logBuf, nil)),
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
	body, err := os.ReadFile(summaryPath)
	if err != nil {
		t.Fatalf("ReadFile(summary sidecar) error = %v", err)
	}
	var result AnalysisResult
	if err := json.Unmarshal(body, &result); err != nil {
		t.Fatalf("summary sidecar JSON decode error = %v: %s", err, body)
	}
	if result.Narrative == "" || len(result.NotableCommands) != 1 || len(result.RecommendedActions) != 1 {
		t.Fatalf("summary sidecar result = %#v", result)
	}
	session, err := st.GetSession(ctx, "s1")
	if err != nil {
		t.Fatalf("GetSession() error = %v", err)
	}
	if session.RiskLevel.String != RiskLow.String() || session.Confidence.String != "high" {
		t.Fatalf("session analysis = risk %#v confidence %#v", session.RiskLevel, session.Confidence)
	}
	if !session.SummaryPath.Valid || session.SummaryPath.String != summaryPath {
		t.Fatalf("SummaryPath = %#v, want %q", session.SummaryPath, summaryPath)
	}
	logs := logBuf.String()
	for _, want := range []string{
		"session analysis available",
		`"session":"s1"`,
		`"scope":"session"`,
		`"risk_level":"low"`,
		`"narrative":"The session listed files and checked the working directory. No rule findings were triggered, so it looks routine."`,
		`"notable_command_count":1`,
		`"finding_count":0`,
		summaryPath,
	} {
		if !strings.Contains(logs, want) {
			t.Fatalf("worker log = %s, missing %q", logs, want)
		}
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
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"{\"summary\":\"ok\",\"risk_level\":\"medium\",\"confidence\":\"high\",\"sensitive_data_observed\":\"none\",\"findings\":[]}"}}]}`))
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

func TestWorkerWritesErrorToSummaryAndReplacesItOnRetry(t *testing.T) {
	ctx := context.Background()
	st := openAnalyzerStore(t, ctx)
	defer st.Close()
	var attempts atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if attempts.Add(1) == 1 {
			http.Error(w, "provider unavailable", http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"{\"summary\":\"ok\",\"risk_level\":\"low\",\"confidence\":\"high\",\"sensitive_data_observed\":\"none\",\"findings\":[]}"}}]}`))
	}))
	defer server.Close()

	now := time.Date(2026, 6, 28, 17, 0, 0, 0, time.UTC)
	summaryPath := filepath.Join(t.TempDir(), "summary.json")
	queue := JobQueue{Store: st, Now: func() time.Time { return now }}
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
	body, err := os.ReadFile(summaryPath)
	if err != nil {
		t.Fatalf("ReadFile(summary error payload) error = %v", err)
	}
	if !strings.Contains(string(body), "status 502") {
		t.Fatalf("summary error payload = %s", body)
	}
	if _, err := os.Stat(summaryPath + ".error.json"); !os.IsNotExist(err) {
		t.Fatalf("error sidecar stat err = %v", err)
	}

	now = now.Add(2 * time.Second)
	ran, err = worker.RunOnce(ctx)
	if err != nil {
		t.Fatalf("RunOnce(retry) error = %v", err)
	}
	if !ran {
		t.Fatal("RunOnce(retry) ran = false")
	}
	body, err = os.ReadFile(summaryPath)
	if err != nil {
		t.Fatalf("ReadFile(summary success payload) error = %v", err)
	}
	if !strings.Contains(string(body), `"summary":"ok"`) || strings.Contains(string(body), `"error"`) {
		t.Fatalf("summary success payload = %s", body)
	}
	if attempts.Load() != 2 {
		t.Fatalf("attempts = %d", attempts.Load())
	}
}

func TestAnalysisLogNarrativeTruncates(t *testing.T) {
	got := analysisLogNarrative(AnalysisResult{Narrative: strings.Repeat("a", 250)})
	if len(got) != 200 {
		t.Fatalf("len(analysisLogNarrative) = %d, want 200", len(got))
	}
}

func TestStoreSinkPersistsSessionFactsAsProvided(t *testing.T) {
	ctx := context.Background()
	st := openAnalyzerStore(t, ctx)
	defer st.Close()
	insertAnalyzerSession(t, ctx, st, "s1")

	summaryPath := "/logs/s1.llm.summary.json"
	sink := StoreSink{Store: st, Now: func() time.Time {
		return time.Date(2026, 6, 28, 17, 1, 0, 0, time.UTC)
	}}
	err := sink.SaveAnalysisResult(ctx, AnalysisRequest{
		SessionID:   "s1",
		Username:    "alice",
		SummaryPath: summaryPath,
		Commands:    []string{"export API_KEY=already-redacted"},
	}, AnalysisResult{
		Summary:    "ok",
		RiskLevel:  RiskMedium,
		Confidence: "high",
		Findings: []Finding{
			{
				RuleName:  "secret",
				Command:   "export TOKEN=already-redacted",
				RiskLevel: RiskHigh,
				Evidence:  "token=already-redacted",
			},
		},
	})
	if err != nil {
		t.Fatalf("SaveAnalysisResult() error = %v", err)
	}
	rows, err := st.ListCorrelationSummaries(ctx, store.ListCorrelationSummariesParams{
		LookbackStart: "2026-06-28T00:00:00Z",
		Username:      "alice",
		RowLimit:      10,
	})
	if err != nil {
		t.Fatalf("ListCorrelationSummaries() error = %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("len(rows) = %d: %#v", len(rows), rows)
	}
	if !strings.Contains(rows[0].FactsJson, "API_KEY=already-redacted") || !strings.Contains(rows[0].FactsJson, "token=already-redacted") {
		t.Fatalf("FactsJson = %s", rows[0].FactsJson)
	}
	if strings.Contains(rows[0].FactsJson, "[REDACTED]") {
		t.Fatalf("FactsJson was re-redacted: %s", rows[0].FactsJson)
	}
	session, err := st.GetSession(ctx, "s1")
	if err != nil {
		t.Fatalf("GetSession() error = %v", err)
	}
	if !session.SummaryPath.Valid || session.SummaryPath.String != summaryPath {
		t.Fatalf("SummaryPath = %#v, want %q", session.SummaryPath, summaryPath)
	}
}

func TestStoreSinkDoesNotDowngradeRuleRisk(t *testing.T) {
	ctx := context.Background()
	st := openAnalyzerStore(t, ctx)
	defer st.Close()
	err := st.CreateSession(ctx, store.CreateSessionParams{
		ID:           "s1",
		Username:     "alice",
		AuthMethod:   "password",
		UpstreamAddr: "upstream:22",
		StartedAt:    "2026-06-28T17:00:00Z",
		RawLogPath:   "/logs/s1",
		RiskLevel:    sql.NullString{String: RiskCritical.String(), Valid: true},
	})
	if err != nil {
		t.Fatalf("CreateSession() error = %v", err)
	}

	err = StoreSink{Store: st}.SaveAnalysisResult(ctx, AnalysisRequest{
		SessionID: "s1",
		Username:  "alice",
	}, AnalysisResult{
		Summary:    "routine",
		RiskLevel:  RiskNone,
		Confidence: "high",
	})
	if err != nil {
		t.Fatalf("SaveAnalysisResult() error = %v", err)
	}
	session, err := st.GetSession(ctx, "s1")
	if err != nil {
		t.Fatalf("GetSession() error = %v", err)
	}
	if session.RiskLevel.String != RiskCritical.String() {
		t.Fatalf("RiskLevel = %#v, want %q", session.RiskLevel, RiskCritical.String())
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
	summaryJSON, err := st.GetRequesterInvestigationSummary(ctx, "s1-requester")
	if err != nil {
		t.Fatalf("GetRequesterInvestigationSummary() error = %v", err)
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
