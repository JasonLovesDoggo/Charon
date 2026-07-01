package analyzer

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"charon/internal/store"
)

const (
	ScopeSession                = "session"
	ScopeRequesterInvestigation = "requester_investigation"
)

type JobQueue struct {
	Store       *store.Store
	Now         func() time.Time
	MaxAttempts int
}

type Job struct {
	Row     store.AnalysisJob
	Request AnalysisRequest
}

func (q JobQueue) Enqueue(ctx context.Context, req AnalysisRequest) error {
	params, err := q.jobParams(req)
	if err != nil {
		return err
	}
	return q.Store.InsertAnalysisJob(ctx, params)
}

func (q JobQueue) EnqueueRequesterInvestigation(ctx context.Context, investigation store.InsertRequesterInvestigationParams, req AnalysisRequest) error {
	params, err := q.jobParams(req)
	if err != nil {
		return err
	}
	return q.Store.InsertRequesterInvestigationJob(ctx, investigation, params)
}

func (q JobQueue) jobParams(req AnalysisRequest) (store.InsertAnalysisJobParams, error) {
	scope := req.Scope
	if scope == "" {
		scope = ScopeSession
		req.Scope = scope
	}
	body, err := json.Marshal(req)
	if err != nil {
		return store.InsertAnalysisJobParams{}, err
	}
	now := utcNow(q.Now)
	maxAttempts := q.MaxAttempts
	if maxAttempts < 1 {
		maxAttempts = 5
	}
	return store.InsertAnalysisJobParams{
		ID:          JobID(req),
		Scope:       scope,
		SessionID:   req.SessionID,
		RequestJson: string(body),
		MaxAttempts: int64(maxAttempts),
		NextRunAt:   now,
		CreatedAt:   now,
		UpdatedAt:   now,
	}, nil
}

func (q JobQueue) Claim(ctx context.Context, workerID string, lease time.Duration) (Job, bool, error) {
	now := time.Now
	if q.Now != nil {
		now = q.Now
	}
	if lease <= 0 {
		lease = time.Minute
	}
	row, err := q.Store.ClaimAnalysisJob(ctx, store.ClaimAnalysisJobParams{
		WorkerID:    sql.NullString{String: workerID, Valid: workerID != ""},
		LockedUntil: sql.NullString{String: now().UTC().Add(lease).Format(time.RFC3339Nano), Valid: true},
		UpdatedAt:   now().UTC().Format(time.RFC3339Nano),
		ClaimNow:    now().UTC().Format(time.RFC3339Nano),
	})
	if err != nil {
		if err == sql.ErrNoRows {
			return Job{}, false, nil
		}
		return Job{}, false, err
	}
	var req AnalysisRequest
	if err := json.Unmarshal([]byte(row.RequestJson), &req); err != nil {
		return Job{}, false, fmt.Errorf("decode analysis job %s: %w", row.ID, err)
	}
	return Job{Row: row, Request: req}, true, nil
}

func (q JobQueue) Complete(ctx context.Context, id string) error {
	now := utcNow(q.Now)
	return q.Store.CompleteAnalysisJob(ctx, store.CompleteAnalysisJobParams{
		CompletedAt: sql.NullString{String: now, Valid: true},
		UpdatedAt:   now,
		ID:          id,
	})
}

func (q JobQueue) Fail(ctx context.Context, job Job, err error) error {
	now := time.Now
	if q.Now != nil {
		now = q.Now
	}
	delay := retryDelay(job.Row.Attempts)
	return q.Store.FailAnalysisJob(ctx, store.FailAnalysisJobParams{
		LastError: sql.NullString{String: err.Error(), Valid: true},
		NextRunAt: now().UTC().Add(delay).Format(time.RFC3339Nano),
		UpdatedAt: now().UTC().Format(time.RFC3339Nano),
		ID:        job.Row.ID,
	})
}

func JobID(req AnalysisRequest) string {
	scope := req.Scope
	if scope == "" {
		scope = ScopeSession
	}
	return scope + ":" + req.SessionID
}

func retryDelay(attempts int64) time.Duration {
	if attempts < 1 {
		attempts = 1
	}
	delay := time.Duration(attempts*attempts) * time.Second
	if delay > 5*time.Minute {
		return 5 * time.Minute
	}
	return delay
}
