package analyzer

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"charon/internal/config"
	"charon/internal/store"
)

func TestShouldInvestigateRequester(t *testing.T) {
	tests := []struct {
		name         string
		threshold    string
		risk         RiskLevel
		summaryCount int
		want         bool
	}{
		{
			name:         "skips empty requester graph",
			risk:         RiskCritical,
			summaryCount: 0,
			threshold:    RiskMedium.String(),
			want:         false,
		},
		{
			name:         "skips single session even above threshold",
			risk:         RiskCritical,
			summaryCount: 1,
			threshold:    RiskLow.String(),
			want:         false,
		},
		{
			name:         "skips clustered activity below threshold",
			risk:         RiskLow,
			summaryCount: 2,
			threshold:    RiskMedium.String(),
			want:         false,
		},
		{
			name:         "investigates clustered activity at threshold",
			risk:         RiskMedium,
			summaryCount: 2,
			threshold:    RiskMedium.String(),
			want:         true,
		},
		{
			name:         "investigates clustered activity above threshold",
			risk:         RiskHigh,
			summaryCount: 2,
			threshold:    RiskMedium.String(),
			want:         true,
		},
		{
			name:         "skips invalid threshold",
			risk:         RiskCritical,
			summaryCount: 2,
			threshold:    "spicy",
			want:         false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ShouldInvestigateRequester(tt.risk, tt.summaryCount, tt.threshold)
			if got != tt.want {
				t.Fatalf("ShouldInvestigateRequester() = %v, want %v", got, tt.want)
			}
		})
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
	err = EnqueueRequesterInvestigation(ctx, st, cfg.Analysis, cfg.Correlation, RequesterInvestigationInput{
		SessionID:            "s2",
		Username:             "bob",
		PublicKeyFingerprint: "SHA256:key-a",
		Risk:                 RiskMedium,
		EndedAt:              time.Date(2026, 6, 28, 17, 2, 0, 0, time.UTC),
		SummaryPath:          "/logs/s2.requester.llm.summary.json",
	})
	if err != nil {
		t.Fatalf("EnqueueRequesterInvestigation() error = %v", err)
	}

	job, ok, err := JobQueue{Store: st}.Claim(ctx, "test-worker", time.Minute)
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
	if request.Scope != ScopeRequesterInvestigation {
		t.Fatalf("Scope = %q", request.Scope)
	}
	if len(request.SessionSummaries) != 2 {
		t.Fatalf("SessionSummaries = %#v", request.SessionSummaries)
	}
	if request.SessionSummaries[0].PublicKeyFingerprint != "SHA256:key-a" {
		t.Fatalf("SessionSummaries[0] = %#v", request.SessionSummaries[0])
	}

}

func TestEnqueueRequesterInvestigationSkipsDisabledCorrelation(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("store.Open() error = %v", err)
	}
	defer st.Close()

	cfg := config.Defaults()
	cfg.Analysis.Enabled = true
	cfg.Correlation.Enabled = false
	err = EnqueueRequesterInvestigation(ctx, st, cfg.Analysis, cfg.Correlation, RequesterInvestigationInput{
		SessionID: "s1",
		Username:  "alice",
		Risk:      RiskCritical,
		EndedAt:   time.Date(2026, 6, 28, 17, 2, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("EnqueueRequesterInvestigation() error = %v", err)
	}
	_, ok, err := JobQueue{Store: st}.Claim(ctx, "test-worker", time.Minute)
	if err != nil {
		t.Fatalf("Claim() error = %v", err)
	}
	if ok {
		t.Fatal("Claim() ok = true")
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
		RiskLevel:    sql.NullString{String: RiskLow.String(), Valid: true},
		PublicKeyFingerprint: sql.NullString{
			String: fingerprint,
			Valid:  true,
		},
	})
	if err != nil {
		t.Fatalf("CreateSession(%s) error = %v", id, err)
	}
}
