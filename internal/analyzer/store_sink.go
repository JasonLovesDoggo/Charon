package analyzer

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"charon/internal/store"
)

type StoreSink struct {
	Store *store.Store
	Now   func() time.Time
}

func (s StoreSink) SaveAnalysisResult(ctx context.Context, req AnalysisRequest, result AnalysisResult) error {
	body, err := json.Marshal(result)
	if err != nil {
		return err
	}
	if req.Scope == ScopeRequesterInvestigation {
		return s.Store.UpdateRequesterInvestigationSummary(ctx, store.UpdateRequesterInvestigationSummaryParams{
			SummaryJson: string(body),
			ID:          req.SessionID,
		})
	}
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	facts, err := json.Marshal(struct {
		Commands []string  `json:"commands"`
		Findings []Finding `json:"findings"`
	}{
		Commands: redactedCommands(req.Commands),
		Findings: RedactFindings(result.Findings),
	})
	if err != nil {
		return err
	}
	if err := s.Store.UpsertSessionSummary(ctx, store.UpsertSessionSummaryParams{
		SessionID:   req.SessionID,
		SummaryJson: string(body),
		FactsJson:   string(facts),
		CreatedAt:   now().UTC().Format(time.RFC3339Nano),
	}); err != nil {
		return err
	}
	return s.Store.UpdateSessionAnalysis(ctx, store.UpdateSessionAnalysisParams{
		RiskLevel:  sql.NullString{String: result.RiskLevel.String(), Valid: result.RiskLevel.Valid()},
		Confidence: sql.NullString{String: result.Confidence, Valid: result.Confidence != ""},
		ID:         req.SessionID,
	})
}

func redactedCommands(commands []string) []string {
	out := make([]string, 0, len(commands))
	for _, command := range commands {
		out = append(out, Redact(command))
	}
	return out
}
