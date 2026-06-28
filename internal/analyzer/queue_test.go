package analyzer

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"charon/internal/store"
)

func TestQueueLogsFullQueueToStore(t *testing.T) {
	ctx := context.Background()
	st := openAnalyzerStore(t, ctx)
	defer st.Close()

	queue := NewQueue(OpenAICompatible{}, StoreLogger{Store: st}, 1, 1, time.Hour)
	queue.now = func() time.Time { return time.Date(2026, 6, 28, 17, 0, 0, 0, time.UTC) }
	if !queue.Enqueue(ctx, AnalysisRequest{SessionID: "s1", Model: "model"}) {
		t.Fatal("first Enqueue() = false")
	}
	if queue.Enqueue(ctx, AnalysisRequest{SessionID: "s2", Model: "model"}) {
		t.Fatal("second Enqueue() = true")
	}

	events, err := st.ListAnalyzerEvents(ctx, 10)
	if err != nil {
		t.Fatalf("ListAnalyzerEvents() error = %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("len(events) = %d", len(events))
	}
	if events[0].Event != "analysis_skipped_queue_full" {
		t.Fatalf("Event = %q", events[0].Event)
	}
}

func TestQueueWorkerLogsCompletionToStore(t *testing.T) {
	ctx := context.Background()
	st := openAnalyzerStore(t, ctx)
	defer st.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"{\"summary\":\"ok\",\"risk_level\":\"low\",\"confidence\":\"high\",\"sensitive_data_observed\":\"none\",\"findings\":[]}"}}]}`))
	}))
	defer server.Close()

	queue := NewQueue(OpenAICompatible{BaseURL: server.URL}, StoreLogger{Store: st}, 1, 4, time.Hour)
	queue.now = func() time.Time { return time.Date(2026, 6, 28, 17, 0, 0, 0, time.UTC) }
	queue.Start(ctx)
	defer queue.Stop()
	summaryPath := filepath.Join(t.TempDir(), "summary.json")
	if !queue.Enqueue(ctx, AnalysisRequest{SessionID: "s1", Model: "model", SummaryPath: summaryPath}) {
		t.Fatal("Enqueue() = false")
	}

	deadline := time.After(5 * time.Second)
	for {
		events, err := st.ListAnalyzerEvents(ctx, 10)
		if err != nil {
			t.Fatalf("ListAnalyzerEvents() error = %v", err)
		}
		for _, event := range events {
			if event.Event == "analysis_completed" {
				if _, err := os.Stat(summaryPath); err != nil {
					t.Fatalf("summary sidecar was not written: %v", err)
				}
				return
			}
		}
		select {
		case <-deadline:
			t.Fatalf("analysis_completed not logged; events=%#v", events)
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func TestQueueWorkerWritesFailureSidecar(t *testing.T) {
	ctx := context.Background()
	st := openAnalyzerStore(t, ctx)
	defer st.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "provider unavailable", http.StatusBadGateway)
	}))
	defer server.Close()

	queue := NewQueue(OpenAICompatible{BaseURL: server.URL}, StoreLogger{Store: st}, 1, 4, time.Hour)
	queue.now = func() time.Time { return time.Date(2026, 6, 28, 17, 0, 0, 0, time.UTC) }
	queue.Start(ctx)
	defer queue.Stop()
	summaryPath := filepath.Join(t.TempDir(), "summary.json")
	if !queue.Enqueue(ctx, AnalysisRequest{SessionID: "s1", Model: "model", SummaryPath: summaryPath}) {
		t.Fatal("Enqueue() = false")
	}

	deadline := time.After(5 * time.Second)
	for {
		events, err := st.ListAnalyzerEvents(ctx, 10)
		if err != nil {
			t.Fatalf("ListAnalyzerEvents() error = %v", err)
		}
		for _, event := range events {
			if event.Event == "analysis_failed" {
				errorPath := summaryPath + ".error.json"
				body, err := os.ReadFile(errorPath)
				if err != nil {
					t.Fatalf("ReadFile(%q) error = %v", errorPath, err)
				}
				if !strings.Contains(string(body), "502 Bad Gateway") {
					t.Fatalf("error sidecar = %s", body)
				}
				return
			}
		}
		select {
		case <-deadline:
			t.Fatalf("analysis_failed not logged; events=%#v", events)
		case <-time.After(10 * time.Millisecond):
		}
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
