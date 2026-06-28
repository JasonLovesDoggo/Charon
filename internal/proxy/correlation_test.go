package proxy

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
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
		summaryCount int
		threshold    string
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

	requests := make(chan capturedChatRequest, 1)
	httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body capturedChatRequest
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatalf("Decode() error = %v", err)
		}
		requests <- body
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"{\"summary\":\"clustered activity\",\"risk_level\":\"medium\",\"confidence\":\"high\",\"sensitive_data_observed\":\"none\",\"findings\":[]}"}}]}`))
	}))
	defer httpServer.Close()

	queue := analyzer.NewQueue(
		analyzer.OpenAICompatible{BaseURL: httpServer.URL},
		analyzer.StoreLogger{Store: st},
		1,
		4,
		time.Hour,
	)
	queue.Start(ctx)
	defer queue.Stop()

	cfg := config.Defaults()
	cfg.Analysis.Enabled = true
	cfg.Analysis.Investigator.Model = "openai/gpt-5.5-20260423"
	cfg.Correlation.Enabled = true
	cfg.Correlation.Lookback = "24h"
	cfg.Correlation.MaxSessionsPerRequester = 10
	rawLogPath := filepath.Join(t.TempDir(), "s2.stdin.raw")
	server := &Server{
		cfg:      cfg,
		store:    st,
		analyzer: queue,
		logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	server.enqueueRequesterInvestigation(ctx, sessionState{
		id:                   "s2",
		username:             "bob",
		publicKeyFingerprint: "SHA256:key-a",
		rawLogPath:           rawLogPath,
	}, time.Date(2026, 6, 28, 17, 2, 0, 0, time.UTC), analyzer.RiskLow)

	var request capturedChatRequest
	select {
	case request = <-requests:
	case <-time.After(5 * time.Second):
		t.Fatal("investigator request was not sent")
	}
	if request.Model != "openai/gpt-5.5-20260423" {
		t.Fatalf("Model = %q", request.Model)
	}
	prompt := request.Messages[1].Content
	for _, want := range []string{"requester_investigation", "created staging directory", "downloaded installer", "SHA256:key-a"} {
		if !strings.Contains(prompt, want) {
			t.Fatalf("prompt missing %q: %s", want, prompt)
		}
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
	path, err := writeCommandSidecar(rawPath, []commandlog.Command{
		{Ordinal: 1, Text: "export TOKEN=rule-secret"},
	}, []analyzer.Finding{
		{
			RuleName:  "secret",
			Command:   "export TOKEN=rule-secret",
			RiskLevel: analyzer.RiskHigh,
			Evidence:  "token=rule-secret",
		},
	})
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

type capturedChatRequest struct {
	Model    string `json:"model"`
	Messages []struct {
		Role    string `json:"role"`
		Content string `json:"content"`
	} `json:"messages"`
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
