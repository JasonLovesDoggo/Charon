package analyzer

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"charon/internal/config"
)

type Worker struct {
	Logger             EventLogger
	Sink               ResultSink
	Log                *slog.Logger
	Now                func() time.Time
	Queue              JobQueue
	WorkerID           string
	Client             OpenAICompatibleClient
	Correlation        config.CorrelationConfig
	Analysis           config.AnalysisConfig
	PollInterval       time.Duration
	LeaseDuration      time.Duration
	BacklogLogInterval time.Duration
	WorkerCount        int
}

func (w Worker) Run(ctx context.Context) error {
	if w.PollInterval <= 0 {
		w.PollInterval = time.Second
	}
	if w.BacklogLogInterval <= 0 {
		w.BacklogLogInterval = 30 * time.Second
	}
	ticker := time.NewTicker(w.PollInterval)
	defer ticker.Stop()
	backlogTicker := time.NewTicker(w.BacklogLogInterval)
	defer backlogTicker.Stop()
	var lastReady int64
	for {
		select {
		case <-backlogTicker.C:
			lastReady = w.logBacklog(ctx, lastReady)
		default:
		}
		ran, err := w.RunOnce(ctx)
		if err != nil {
			w.log("analysis worker failed", "err", err)
		}
		if ran {
			continue
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		case <-backlogTicker.C:
			lastReady = w.logBacklog(ctx, lastReady)
		}
	}
}

func (w Worker) RunOnce(ctx context.Context) (bool, error) {
	job, ok, err := w.Queue.Claim(ctx, w.workerID(), w.LeaseDuration)
	if err != nil || !ok {
		return false, err
	}
	req, err := w.prepareRequest(job.Request)
	if err != nil {
		_ = w.Queue.Fail(ctx, job, err)
		w.logEvent(ctx, Event{
			SessionID:   job.Request.SessionID,
			Event:       "analysis_failed",
			PayloadJSON: jsonPayload(map[string]string{"error": err.Error()}),
		})
		return true, nil
	}
	w.logger().Info("analyzing session", "session", req.SessionID, "scope", req.Scope, "commands", len(req.Commands))
	result, err := w.Client.Analyze(ctx, req)
	if err != nil {
		if req.SummaryPath != "" {
			writeAtomic(req.SummaryPath, []byte(jsonPayload(map[string]string{"error": err.Error()})+"\n"))
		}
		_ = w.Queue.Fail(ctx, job, err)
		w.logEvent(ctx, Event{
			SessionID:   req.SessionID,
			Event:       "analysis_failed",
			PayloadJSON: jsonPayload(map[string]string{"error": err.Error()}),
		})
		return true, nil
	}
	if w.Sink != nil {
		if err := w.Sink.SaveAnalysisResult(ctx, req, result); err != nil {
			_ = w.Queue.Fail(ctx, job, err)
			w.logEvent(ctx, Event{
				SessionID:   req.SessionID,
				Event:       "analysis_result_persist_failed",
				PayloadJSON: jsonPayload(map[string]string{"error": err.Error()}),
			})
			return true, nil
		}
	}
	if err := w.enqueueRequesterInvestigation(ctx, req, result); err != nil {
		_ = w.Queue.Fail(ctx, job, err)
		w.logEvent(ctx, Event{
			SessionID:   req.SessionID,
			Event:       "requester_investigation_enqueue_failed",
			PayloadJSON: jsonPayload(map[string]string{"error": err.Error()}),
		})
		return true, nil
	}
	if err := w.Queue.Complete(ctx, job.Row.ID); err != nil {
		return true, err
	}
	// Write the summary sidecar only after the job is durably complete, so a job
	// that gets rolled back to retry never leaves a valid-looking summary on disk.
	if req.SummaryPath != "" {
		writeAtomic(req.SummaryPath, []byte(jsonPayload(result)+"\n"))
	}
	w.logger().Info("session analysis available",
		"session", req.SessionID,
		"scope", req.Scope,
		"risk_level", result.RiskLevel.String(),
		"narrative", analysisLogNarrative(result),
		"notable_command_count", len(result.NotableCommands),
		"finding_count", len(result.Findings),
		"summary_path", req.SummaryPath,
	)
	w.logEvent(ctx, Event{
		SessionID:   req.SessionID,
		Event:       "analysis_completed",
		PayloadJSON: jsonPayload(result),
	})
	return true, nil
}

func (w Worker) prepareRequest(req AnalysisRequest) (AnalysisRequest, error) {
	if req.Scope == "" {
		req.Scope = ScopeSession
	}
	switch req.Scope {
	case ScopeSession:
		if req.Model == "" {
			req.Model = w.Analysis.Screener.Model
		}
		if req.ReasoningEffort == "" {
			req.ReasoningEffort = w.Analysis.Screener.ReasoningEffort
		}
	case ScopeRequesterInvestigation:
		if req.Model == "" {
			req.Model = w.Analysis.Investigator.Model
		}
		if req.ReasoningEffort == "" {
			req.ReasoningEffort = w.Analysis.Investigator.ReasoningEffort
		}
	default:
		return AnalysisRequest{}, fmt.Errorf("analysis scope %q is invalid", req.Scope)
	}
	if req.Model == "" {
		return AnalysisRequest{}, fmt.Errorf("analysis model is required for %s", req.Scope)
	}
	return req, nil
}

func (w Worker) enqueueRequesterInvestigation(ctx context.Context, req AnalysisRequest, result AnalysisResult) error {
	if req.Scope != ScopeSession {
		return nil
	}
	now := time.Now
	if w.Now != nil {
		now = w.Now
	}
	endedAt := now().UTC()
	if req.EndedAt != "" {
		parsed, err := time.Parse(time.RFC3339Nano, req.EndedAt)
		if err != nil {
			return fmt.Errorf("parse analysis ended_at: %w", err)
		}
		endedAt = parsed
	}
	return EnqueueRequesterInvestigation(ctx, w.Queue.Store, w.Analysis, w.Correlation, RequesterInvestigationInput{
		SessionID:            req.SessionID,
		Username:             req.Username,
		PublicKeyFingerprint: req.PublicKeyFingerprint,
		Risk:                 result.RiskLevel,
		EndedAt:              endedAt,
		SummaryPath:          req.RequesterSummaryPath,
	})
}

func (w Worker) logBacklog(ctx context.Context, lastReady int64) int64 {
	now := utcNow(w.Now)
	stats, err := w.Queue.Store.GetAnalysisBacklogStats(ctx, now)
	if err != nil {
		w.log("analysis backlog stats failed", "err", err)
		return lastReady
	}
	ready := stats.ReadyCount
	if ready == 0 {
		return 0
	}
	event := "analysis_backlog"
	if ready > lastReady {
		event = "analysis_backlog_growing"
	}
	w.logEvent(ctx, Event{
		Event:      event,
		QueueDepth: int(ready),
		Workers:    w.workerCount(),
		PayloadJSON: jsonPayload(map[string]any{
			"oldest_ready_at": stats.OldestReadyAt,
			"recommendation":  "spin_up_another_worker",
		}),
	})
	return ready
}

func (w Worker) logEvent(ctx context.Context, event Event) {
	if w.Logger == nil {
		return
	}
	event.CreatedAt = utcNow(w.Now)
	_ = w.Logger.LogAnalyzerEvent(ctx, event)
}

func (w Worker) log(msg string, args ...any) {
	w.logger().Error(msg, args...)
}

func (w Worker) logger() *slog.Logger {
	if w.Log != nil {
		return w.Log
	}
	return slog.New(slog.NewJSONHandler(os.Stderr, nil))
}

func (w Worker) workerID() string {
	if w.WorkerID != "" {
		return w.WorkerID
	}
	host, err := os.Hostname()
	if err != nil {
		host = "unknown"
	}
	return host
}

func (w Worker) workerCount() int {
	if w.WorkerCount > 0 {
		return w.WorkerCount
	}
	return 1
}

func analysisLogNarrative(result AnalysisResult) string {
	text := strings.TrimSpace(result.Narrative)
	if text == "" {
		text = strings.TrimSpace(result.Summary)
	}
	if len(text) <= 200 {
		return text
	}
	runes := []rune(text)
	if len(runes) <= 200 {
		return text
	}
	return string(runes[:200])
}
