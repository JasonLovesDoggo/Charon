package proxy

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"charon/internal/analyzer"
	"charon/internal/commandlog"
	"charon/internal/store"

	"github.com/cespare/xxhash/v2"
)

func (s *Server) finalizeSession(ctx context.Context, state sessionState, endedAt time.Time) {
	raw, err := os.ReadFile(state.rawLogPath)
	if err != nil {
		s.logger.Error("read raw session log failed", "session", state.id, "err", err)
		return
	}
	commands := commandlog.ExtractCommands(raw)
	commandTexts := rawCommandTexts(commands)
	findings := analyzer.ApplyRules(s.rules, commandTexts)
	commandFacts, redactedCommands, redactedFindings := prepareCommandFacts(commands, findings)
	risk := analyzer.MaxRisk(findings)
	commandLogPath, err := writeCommandSidecar(state.rawLogPath, commandFacts)
	if err != nil {
		s.logger.Error("write command sidecar failed", "session", state.id, "err", err)
	}
	s.persistSessionFacts(ctx, state, endedAt, commandFacts, redactedCommands, redactedFindings, risk, commandLogPath)
	if err := analyzer.EnqueueRequesterInvestigation(ctx, s.store, s.cfg.Analysis, s.cfg.Correlation, analyzer.RequesterInvestigationInput{
		SessionID:            state.id,
		Username:             state.username,
		PublicKeyFingerprint: state.publicKeyFingerprint,
		Risk:                 risk,
		EndedAt:              endedAt,
		SummaryPath:          sidecarPath(state.rawLogPath, "requester.llm.summary.json"),
	}); err != nil {
		s.logger.Error("enqueue requester investigation failed", "session", state.id, "err", err)
	}
	if s.store != nil && s.cfg.Analysis.Enabled {
		if err := s.enqueueAnalysisJob(ctx, analyzer.AnalysisRequest{
			SessionID:            state.id,
			Username:             state.username,
			PublicKeyFingerprint: state.publicKeyFingerprint,
			Scope:                analyzer.ScopeSession,
			Commands:             limitStringsBytes(redactedCommands, s.cfg.Analysis.MaxTranscriptBytes),
			RuleFindings:         redactedFindings,
			Model:                s.cfg.Analysis.Screener.Model,
			ReasoningEffort:      s.cfg.Analysis.Screener.ReasoningEffort,
			SummaryPath:          sidecarPath(state.rawLogPath, "llm.summary.json"),
		}); err != nil {
			s.logger.Error("enqueue analysis job failed", "session", state.id, "err", err)
		}
	}
}

func (s *Server) enqueueAnalysisJob(ctx context.Context, req analyzer.AnalysisRequest) error {
	return analyzer.JobQueue{Store: s.store}.Enqueue(ctx, req)
}

func (s *Server) persistSessionFacts(ctx context.Context, state sessionState, endedAt time.Time, commands []commandFact, redactedCommands []string, redactedFindings []analyzer.Finding, risk analyzer.RiskLevel, commandLogPath string) {
	if s.store == nil {
		return
	}
	for _, command := range commands {
		err := s.store.InsertCommand(ctx, store.InsertCommandParams{
			SessionID:            state.id,
			Ordinal:              int64(command.Ordinal),
			CommandRedacted:      command.Redacted,
			CommandHash:          command.Hash,
			StartedAt:            nullableString(state.startedAt.Format(time.RFC3339Nano)),
			RuleRiskLevel:        nullableString(command.Risk.String()),
			CategoriesJson:       findingsJSON(command.Categories),
			AttackTechniquesJson: findingsJSON(command.AttackTechniques),
			EvidenceJson:         findingsJSON(command.Evidence),
		})
		if err != nil {
			s.logger.Error("insert command failed", "session", state.id, "err", err)
		}
	}
	summaryPath := sidecarPath(state.rawLogPath, "summary.json")
	summaryJSON := findingsJSON(map[string]any{
		"summary":       "static analysis completed",
		"risk_level":    risk,
		"command_count": len(commands),
		"findings":      redactedFindings,
	})
	factsJSON := findingsJSON(map[string]any{
		"commands": redactedCommands,
		"findings": redactedFindings,
	})
	_ = os.WriteFile(summaryPath, []byte(summaryJSON+"\n"), 0o600)
	_ = s.store.UpsertSessionSummary(ctx, store.UpsertSessionSummaryParams{
		SessionID:   state.id,
		SummaryJson: summaryJSON,
		FactsJson:   factsJSON,
		CreatedAt:   endedAt.Format(time.RFC3339Nano),
	})
	err := s.store.EndSession(ctx, store.EndSessionParams{
		EndedAt:        nullableString(endedAt.Format(time.RFC3339Nano)),
		CommandLogPath: nullableString(commandLogPath),
		SummaryPath:    nullableString(summaryPath),
		RiskLevel:      nullableString(risk.String()),
		Confidence:     nullableString("medium"),
		ID:             state.id,
	})
	if err != nil {
		s.logger.Error("end session failed", "session", state.id, "err", err)
	}
}

type commandFact struct {
	Redacted         string
	Hash             string
	Categories       []string
	AttackTechniques []string
	Evidence         []string
	Risk             analyzer.RiskLevel
	Ordinal          int
}

func prepareCommandFacts(commands []commandlog.Command, findings []analyzer.Finding) ([]commandFact, []string, []analyzer.Finding) {
	facts := make([]commandFact, 0, len(commands))
	redactedCommands := make([]string, 0, len(commands))
	var redactedFindings []analyzer.Finding
	for _, command := range commands {
		redacted := analyzer.Redact(command.Text)
		commandFindings := redactFindingsForCommand(command.Text, redacted, findings)
		fact := commandFact{
			Ordinal:          command.Ordinal,
			Redacted:         redacted,
			Hash:             commandHash(command.Text),
			Risk:             analyzer.MaxRisk(commandFindings),
			Categories:       categoriesForFindings(commandFindings),
			AttackTechniques: techniquesForFindings(commandFindings),
			Evidence:         evidenceForFindings(commandFindings),
		}
		facts = append(facts, fact)
		redactedCommands = append(redactedCommands, redacted)
		redactedFindings = append(redactedFindings, commandFindings...)
	}
	return facts, redactedCommands, redactedFindings
}

func redactFindingsForCommand(command string, redacted string, findings []analyzer.Finding) []analyzer.Finding {
	var out []analyzer.Finding
	for _, finding := range findings {
		if finding.Command != command {
			continue
		}
		finding.Command = redacted
		finding.Categories = append([]string(nil), finding.Categories...)
		finding.AttackTechniques = append([]string(nil), finding.AttackTechniques...)
		finding.Evidence = analyzer.Redact(finding.Evidence)
		out = append(out, finding)
	}
	return out
}

func writeCommandSidecar(rawPath string, commands []commandFact) (string, error) {
	path := sidecarPath(rawPath, "commands.jsonl")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	defer file.Close()
	enc := json.NewEncoder(file)
	for _, command := range commands {
		if err := enc.Encode(map[string]any{
			"ordinal":           command.Ordinal,
			"command_redacted":  command.Redacted,
			"command_hash":      command.Hash,
			"risk_level":        command.Risk,
			"categories":        command.Categories,
			"attack_techniques": command.AttackTechniques,
			"evidence":          command.Evidence,
		}); err != nil {
			return "", err
		}
	}
	return path, nil
}

func rawCommandTexts(commands []commandlog.Command) []string {
	out := make([]string, 0, len(commands))
	for _, command := range commands {
		out = append(out, command.Text)
	}
	return out
}

func sidecarPath(rawPath string, suffix string) string {
	ext := filepath.Ext(rawPath)
	return rawPath[:len(rawPath)-len(ext)] + "." + suffix
}

func commandHash(command string) string {
	return strconv.FormatUint(xxhash.Sum64String(command), 16)
}

func categoriesForFindings(findings []analyzer.Finding) []string {
	var out []string
	for _, finding := range findings {
		out = append(out, finding.Categories...)
	}
	return out
}

func techniquesForFindings(findings []analyzer.Finding) []string {
	var out []string
	for _, finding := range findings {
		out = append(out, finding.AttackTechniques...)
	}
	return out
}

func evidenceForFindings(findings []analyzer.Finding) []string {
	var out []string
	for _, finding := range findings {
		out = append(out, finding.Evidence)
	}
	return out
}

func findingsJSON(v any) string {
	body, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	return string(body)
}

func limitStringsBytes(values []string, maxBytes int64) []string {
	if maxBytes < 1 {
		return nil
	}
	var used int64
	out := make([]string, 0, len(values))
	for _, value := range values {
		if used >= maxBytes {
			break
		}
		remaining := maxBytes - used
		if int64(len(value)) <= remaining {
			out = append(out, value)
			used += int64(len(value))
			continue
		}
		out = append(out, value[:remaining])
		break
	}
	return out
}

func nullableString(s string) sql.NullString {
	return sql.NullString{String: s, Valid: s != ""}
}

func (s sessionState) String() string {
	return fmt.Sprintf("%s/%s", s.username, s.id)
}
