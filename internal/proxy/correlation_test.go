package proxy

import (
	"context"
	"database/sql"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"charon/internal/analyzer"
	"charon/internal/commandlog"
	"charon/internal/config"
	"charon/internal/store"
)

func TestShouldInvestigateRequester(t *testing.T) {
	tests := []struct {
		name         string
		risk         analyzer.RiskLevel
		threshold    string
		summaryCount int
		want         bool
	}{
		{
			name:         "skips empty requester graph",
			risk:         analyzer.RiskCritical,
			summaryCount: 0,
			threshold:    string(analyzer.RiskMedium),
			want:         false,
		},
		{
			name:         "investigates clustered low risk activity",
			risk:         analyzer.RiskLow,
			summaryCount: 2,
			threshold:    string(analyzer.RiskMedium),
			want:         true,
		},
		{
			name:         "investigates single high risk session",
			risk:         analyzer.RiskHigh,
			summaryCount: 1,
			threshold:    string(analyzer.RiskMedium),
			want:         true,
		},
		{
			name:         "skips single low risk session",
			risk:         analyzer.RiskLow,
			summaryCount: 1,
			threshold:    string(analyzer.RiskMedium),
			want:         false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := shouldInvestigateRequester(tt.risk, tt.summaryCount, tt.threshold)
			if got != tt.want {
				t.Fatalf("shouldInvestigateRequester() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestLimitStringsBytes(t *testing.T) {
	got := limitStringsBytes([]string{"abc", "def", "ghi"}, 5)
	want := []string{"abc", "de"}
	if len(got) != len(want) {
		t.Fatalf("len(got) = %d, want %d: %#v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got[%d] = %q, want %q", i, got[i], want[i])
		}
	}
	if got := limitStringsBytes([]string{"abc"}, 0); got != nil {
		t.Fatalf("limitStringsBytes() = %#v", got)
	}
}

func TestEnqueueRequesterInvestigationUsesStoredSummaries(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("store.Open() error = %v", err)
	}
	defer st.Close()

	insertCorrelationSession(t, ctx, st, "s1", "alice", "SHA256:key-a", "2026-06-28T17:00:00Z")
	insertCorrelationSession(t, ctx, st, "s2", "bob", "SHA256:key-a", "2026-06-28T17:01:00Z")
	for _, item := range []struct {
		id      string
		summary string
	}{
		{id: "s1", summary: "created staging directory"},
		{id: "s2", summary: "downloaded installer"},
	} {
		err := st.UpsertSessionSummary(ctx, store.UpsertSessionSummaryParams{
			SessionID:   item.id,
			SummaryJson: `{"summary":"` + item.summary + `"}`,
			FactsJson:   `{"commands":["whoami"]}`,
			CreatedAt:   "2026-06-28T17:10:00Z",
		})
		if err != nil {
			t.Fatalf("UpsertSessionSummary(%s) error = %v", item.id, err)
		}
	}

	cfg := config.Defaults()
	cfg.Analysis.Enabled = true
	cfg.Analysis.Investigator.Model = "openai/gpt-5.5-20260423"
	cfg.Correlation.Enabled = true
	cfg.Correlation.Lookback = "24h"
	cfg.Correlation.MaxSessionsPerRequester = 10
	rawLogPath := filepath.Join(t.TempDir(), "s2.stdin.raw")
	server := &Server{
		cfg:    cfg,
		store:  st,
		logger: slog.Default(),
	}
	server.enqueueRequesterInvestigation(ctx, sessionState{
		id:                   "s2",
		username:             "bob",
		publicKeyFingerprint: "SHA256:key-a",
		rawLogPath:           rawLogPath,
	}, time.Date(2026, 6, 28, 17, 2, 0, 0, time.UTC), analyzer.RiskLow)

	job, ok, err := analyzer.JobQueue{Store: st}.Claim(ctx, "test-worker", time.Minute)
	if err != nil {
		t.Fatalf("Claim() error = %v", err)
	}
	if !ok {
		t.Fatal("Claim() ok = false")
	}
	request := job.Request
	if request.Model != "openai/gpt-5.5-20260423" {
		t.Fatalf("Model = %q", request.Model)
	}
	if request.Scope != analyzer.ScopeRequesterInvestigation {
		t.Fatalf("Scope = %q", request.Scope)
	}
	if len(request.SessionSummaries) != 2 {
		t.Fatalf("SessionSummaries = %#v", request.SessionSummaries)
	}
	if request.SessionSummaries[0].PublicKeyFingerprint != "SHA256:key-a" {
		t.Fatalf("SessionSummaries[0] = %#v", request.SessionSummaries[0])
	}

	var count int
	err = st.DB.QueryRowContext(ctx, "select count(*) from requester_investigations where id = ?", "s2-requester").Scan(&count)
	if err != nil && err != sql.ErrNoRows {
		t.Fatalf("QueryRowContext() error = %v", err)
	}
	if count != 1 {
		t.Fatalf("requester investigation rows = %d", count)
	}
}

func TestWriteCommandSidecarRedactsFindingCommands(t *testing.T) {
	rawPath := filepath.Join(t.TempDir(), "session.stdin.raw")
	if err := os.WriteFile(rawPath, []byte("export TOKEN=rule-secret\n"), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	commands := []commandlog.Command{
		{Ordinal: 1, Text: "export TOKEN=rule-secret"},
	}
	findings := []analyzer.Finding{
		{
			RuleName:  "secret",
			Command:   "export TOKEN=rule-secret",
			RiskLevel: analyzer.RiskHigh,
			Evidence:  "token=rule-secret",
		},
	}
	facts, _, _ := prepareCommandFacts(commands, findings)
	path, err := writeCommandSidecar(rawPath, facts)
	if err != nil {
		t.Fatalf("writeCommandSidecar() error = %v", err)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}
	if strings.Contains(string(body), "rule-secret") {
		t.Fatalf("sidecar leaked secret: %s", body)
	}
}

func insertCorrelationSession(t *testing.T, ctx context.Context, st *store.Store, id string, username string, fingerprint string, startedAt string) {
	t.Helper()
	err := st.CreateSession(ctx, store.CreateSessionParams{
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
