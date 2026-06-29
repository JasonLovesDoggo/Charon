package proxy

import (
	"context"
	"time"

	"charon/internal/analyzer"
	"charon/internal/store"
)

func (s *Server) enqueueRequesterInvestigation(ctx context.Context, state sessionState, endedAt time.Time, risk analyzer.RiskLevel) {
	if s.store == nil || !s.cfg.Analysis.Enabled || !s.cfg.Correlation.Enabled {
		return
	}
	lookback, err := s.cfg.Correlation.LookbackDuration()
	if err != nil {
		s.logger.Error("correlation lookback invalid", "session", state.id, "err", err)
		return
	}
	summaries, err := s.store.ListCorrelationSummaries(ctx, store.ListCorrelationSummariesParams{
		LookbackStart:        endedAt.Add(-lookback).Format(time.RFC3339Nano),
		Username:             state.username,
		PublicKeyFingerprint: state.publicKeyFingerprint,
		RowLimit:             int64(s.cfg.Correlation.MaxSessionsPerRequester),
	})
	if err != nil {
		s.logger.Error("list correlation summaries failed", "session", state.id, "err", err)
		return
	}
	if !shouldInvestigateRequester(risk, len(summaries), s.cfg.Correlation.MinRiskForInvestigation) {
		return
	}

	investigationID := state.id + "-requester"
	sourceIDs := make([]string, 0, len(summaries))
	inputs := make([]analyzer.Summary, 0, len(summaries))
	for _, summary := range summaries {
		sourceIDs = append(sourceIDs, summary.SessionID)
		inputs = append(inputs, analyzer.Summary{
			SessionID:            summary.SessionID,
			Username:             summary.Username,
			PublicKeyFingerprint: summary.PublicKeyFingerprint.String,
			StartedAt:            summary.StartedAt,
			RiskLevel:            analyzer.RiskLevel(summary.RiskLevel.String),
			SummaryJSON:          summary.SummaryJson,
			FactsJSON:            summary.FactsJson,
		})
	}
	insertErr := s.store.InsertRequesterInvestigation(ctx, store.InsertRequesterInvestigationParams{
		ID:                       investigationID,
		JoinUsername:             nullableString(state.username),
		JoinPublicKeyFingerprint: nullableString(state.publicKeyFingerprint),
		LookbackStart:            endedAt.Add(-lookback).Format(time.RFC3339Nano),
		LookbackEnd:              endedAt.Format(time.RFC3339Nano),
		SourceSessionIdsJson:     findingsJSON(sourceIDs),
		SummaryJson: findingsJSON(map[string]any{
			"status":               "queued",
			"scope":                analyzer.ScopeRequesterInvestigation,
			"trigger_session_id":   state.id,
			"source_session_count": len(sourceIDs),
		}),
		CreatedAt: endedAt.Format(time.RFC3339Nano),
	})
	if insertErr != nil {
		s.logger.Error("insert requester investigation failed", "session", state.id, "err", insertErr)
	}
	if err := s.enqueueAnalysisJob(ctx, analyzer.AnalysisRequest{
		SessionID:            investigationID,
		Username:             state.username,
		PublicKeyFingerprint: state.publicKeyFingerprint,
		Scope:                analyzer.ScopeRequesterInvestigation,
		SessionSummaries:     inputs,
		Model:                s.cfg.Analysis.Investigator.Model,
		ReasoningEffort:      s.cfg.Analysis.Investigator.ReasoningEffort,
		SummaryPath:          sidecarPath(state.rawLogPath, "requester.llm.summary.json"),
	}); err != nil {
		s.logger.Error("enqueue requester analysis job failed", "session", state.id, "err", err)
	}
}

func shouldInvestigateRequester(risk analyzer.RiskLevel, summaryCount int, threshold string) bool {
	if summaryCount == 0 {
		return false
	}
	if summaryCount > 1 {
		return true
	}
	return riskWeight(risk) >= riskWeight(analyzer.RiskLevel(threshold))
}

func riskWeight(level analyzer.RiskLevel) int {
	switch level {
	case analyzer.RiskCritical:
		return 5
	case analyzer.RiskHigh:
		return 4
	case analyzer.RiskMedium:
		return 3
	case analyzer.RiskLow:
		return 2
	default:
		return 1
	}
}
