package analyzer

import (
	"context"
	"errors"
	"fmt"
	"time"

	"charon/internal/config"
	"charon/internal/store"
)

type RequesterInvestigationInput struct {
	EndedAt              time.Time
	Risk                 RiskLevel
	SessionID            string
	Username             string
	PublicKeyFingerprint string
	SummaryPath          string
}

func EnqueueRequesterInvestigation(ctx context.Context, st *store.Store, analysis config.AnalysisConfig, correlation config.CorrelationConfig, input RequesterInvestigationInput) error {
	if st == nil || !analysis.Enabled || !correlation.Enabled {
		return nil
	}
	if analysis.Investigator.RunOn == "disabled" {
		return nil
	}
	lookback, err := correlation.LookbackDuration()
	if err != nil {
		return fmt.Errorf("correlation lookback: %w", err)
	}
	summaries, err := st.ListCorrelationSummaries(ctx, store.ListCorrelationSummariesParams{
		LookbackStart:        input.EndedAt.Add(-lookback).Format(time.RFC3339Nano),
		Username:             input.Username,
		PublicKeyFingerprint: input.PublicKeyFingerprint,
		RowLimit:             int64(correlation.MaxSessionsPerRequester),
	})
	if err != nil {
		return fmt.Errorf("list correlation summaries: %w", err)
	}
	if !ShouldInvestigateRequester(input.Risk, len(summaries), correlation.MinRiskForInvestigation) {
		return nil
	}

	investigationID := input.SessionID + "-requester"
	sourceIDs := make([]string, 0, len(summaries))
	requests := make([]Summary, 0, len(summaries))
	for _, summary := range summaries {
		risk := RiskNone
		if summary.RiskLevel.Valid {
			parsed, err := ParseRiskLevel(summary.RiskLevel.String)
			if err != nil {
				return fmt.Errorf("parse session %s risk level: %w", summary.SessionID, err)
			}
			risk = parsed
		}
		sourceIDs = append(sourceIDs, summary.SessionID)
		requests = append(requests, Summary{
			SessionID:            summary.SessionID,
			Username:             summary.Username,
			PublicKeyFingerprint: summary.PublicKeyFingerprint.String,
			StartedAt:            summary.StartedAt,
			RiskLevel:            risk,
			SummaryJSON:          summary.SummaryJson,
			FactsJSON:            summary.FactsJson,
		})
	}
	insertErr := st.InsertRequesterInvestigation(ctx, store.InsertRequesterInvestigationParams{
		ID:                       investigationID,
		JoinUsername:             nullString(input.Username),
		JoinPublicKeyFingerprint: nullString(input.PublicKeyFingerprint),
		LookbackStart:            input.EndedAt.Add(-lookback).Format(time.RFC3339Nano),
		LookbackEnd:              input.EndedAt.Format(time.RFC3339Nano),
		SourceSessionIdsJson:     jsonPayload(sourceIDs),
		SummaryJson: jsonPayload(map[string]any{
			"status":               "queued",
			"scope":                ScopeRequesterInvestigation,
			"trigger_session_id":   input.SessionID,
			"source_session_count": len(sourceIDs),
		}),
		CreatedAt: input.EndedAt.Format(time.RFC3339Nano),
	})
	enqueueErr := JobQueue{Store: st}.Enqueue(ctx, AnalysisRequest{
		SessionID:            investigationID,
		Username:             input.Username,
		PublicKeyFingerprint: input.PublicKeyFingerprint,
		Scope:                ScopeRequesterInvestigation,
		SessionSummaries:     requests,
		Model:                analysis.Investigator.Model,
		ReasoningEffort:      analysis.Investigator.ReasoningEffort,
		SummaryPath:          input.SummaryPath,
	})
	return errors.Join(insertErr, enqueueErr)
}

func ShouldInvestigateRequester(risk RiskLevel, summaryCount int, threshold string) bool {
	if summaryCount == 0 {
		return false
	}
	if summaryCount > 1 {
		return true
	}
	thresholdRisk, err := ParseRiskLevel(threshold)
	if err != nil {
		return false
	}
	return risk >= thresholdRisk
}
