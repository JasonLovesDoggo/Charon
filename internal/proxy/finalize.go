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
	file, err := os.Open(state.rawLogPath)
	if err != nil {
		s.logger.Error("read raw session log failed", "session", state.id, "err", err)
		s.abortSession(ctx, state, endedAt)
		return
	}
	defer file.Close()
	result, err := commandlog.ExtractCommands(file, commandlog.Limits{
		// Every command is parsed, rule-scanned, and stored, no matter how long the
		// session runs. Only a single pasted command (MaxCommandBytes), a pathological
		// command count (MaxCommands), or a raw-byte flood (MaxRawBytes) truncates and
		// flags; a merely long, legitimate session does neither.
		MaxCommandBytes: s.cfg.Analysis.MaxCommandBytes,
		MaxRawBytes:     s.cfg.Analysis.MaxRawLogBytes,
		MaxCommands:     s.cfg.Analysis.MaxCommands,
	})
	if err != nil {
		s.logger.Error("extract commands failed", "session", state.id, "err", err)
		s.abortSession(ctx, state, endedAt)
		return
	}
	commands := result.Commands
	commandFacts, redactedCommands, redactedFindings := prepareCommandFacts(commands, s.rules, s.redactor)
	if result.Truncated && !hasOversizedInputFinding(redactedFindings) {
		redactedFindings = append(redactedFindings, oversizedInputFinding(""))
	}
	risk := analyzer.MaxRisk(redactedFindings)
	commandLogPath, err := writeCommandSidecar(state.rawLogPath, commandFacts)
	if err != nil {
		s.logger.Error("write command sidecar failed", "session", state.id, "err", err)
	}
	s.persistSessionFacts(ctx, state, endedAt, commandFacts, risk, commandLogPath)
	if s.store != nil && s.cfg.Analysis.Enabled {
		if err := s.enqueueAnalysisJob(ctx, analyzer.AnalysisRequest{
			SessionID:            state.id,
			Username:             state.username,
			PublicKeyFingerprint: state.publicKeyFingerprint,
			Scope:                analyzer.ScopeSession,
			EndedAt:              endedAt.Format(time.RFC3339Nano),
			Commands:             limitTranscriptForLLM(redactedCommands, s.cfg.Analysis.MaxTranscriptBytes),
			RuleFindings:         redactedFindings,
			Truncated:            result.Truncated,
			SummaryPath:          sidecarPath(state.rawLogPath, "llm.summary.json"),
			RequesterSummaryPath: sidecarPath(state.rawLogPath, "requester.llm.summary.json"),
		}); err != nil {
			s.logger.Error("enqueue analysis job failed", "session", state.id, "err", err)
		}
	}
}

func (s *Server) enqueueAnalysisJob(ctx context.Context, req analyzer.AnalysisRequest) error {
	return analyzer.JobQueue{Store: s.store}.Enqueue(ctx, req)
}

// abortSession finalizes a session row whose upstream connection never came up,
// so it does not linger with a NULL ended_at. There is no transcript to analyze,
// so no facts or analysis job are produced.
func (s *Server) abortSession(ctx context.Context, state sessionState, endedAt time.Time) {
	if s.store == nil {
		return
	}
	err := s.store.EndSession(ctx, store.EndSessionParams{
		EndedAt:   nullableString(endedAt.Format(time.RFC3339Nano)),
		RiskLevel: nullableString(analyzer.RiskNone.String()),
		ID:        state.id,
	})
	if err != nil {
		s.logger.Error("end aborted session failed", "session", state.id, "err", err)
	}
}

func (s *Server) persistSessionFacts(ctx context.Context, state sessionState, endedAt time.Time, commands []commandFact, risk analyzer.RiskLevel, commandLogPath string) {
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
	err := s.store.EndSession(ctx, store.EndSessionParams{
		EndedAt:        nullableString(endedAt.Format(time.RFC3339Nano)),
		CommandLogPath: nullableString(commandLogPath),
		RiskLevel:      nullableString(risk.String()),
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

const (
	oversizedInputRuleName = "oversized_input"
	oversizedInputEvidence = "input exceeded the configured analysis cap and was truncated before rule scanning"
)

func prepareCommandFacts(commands []commandlog.Command, rules []analyzer.Rule, redactor *analyzer.Redactor) ([]commandFact, []string, []analyzer.Finding) {
	facts := make([]commandFact, 0, len(commands))
	redactedCommands := make([]string, 0, len(commands))
	var redactedFindings []analyzer.Finding
	for _, command := range commands {
		redacted := redactor.Redact(command.Text)
		findings := analyzer.ApplyRulesToCommand(rules, command.Text)
		commandFindings := make([]analyzer.Finding, 0, len(findings)+1)
		for _, finding := range findings {
			finding.Command = redacted
			finding.Categories = append([]string(nil), finding.Categories...)
			finding.AttackTechniques = append([]string(nil), finding.AttackTechniques...)
			finding.Evidence = redactor.Redact(finding.Evidence)
			commandFindings = append(commandFindings, finding)
		}
		if command.Truncated {
			commandFindings = append(commandFindings, oversizedInputFinding(redacted))
		}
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

func oversizedInputFinding(command string) analyzer.Finding {
	return analyzer.Finding{
		RuleName:   oversizedInputRuleName,
		Command:    command,
		RiskLevel:  analyzer.RiskMedium,
		Categories: []string{"defense_evasion"},
		Evidence:   oversizedInputEvidence,
	}
}

func hasOversizedInputFinding(findings []analyzer.Finding) bool {
	for _, finding := range findings {
		if finding.RuleName == oversizedInputRuleName && finding.Evidence == oversizedInputEvidence {
			return true
		}
	}
	return false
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

// limitTranscriptForLLM returns the leading commands whose combined size fits
// within maxBytes. The full transcript is still stored per-command and every
// rule finding is sent to the analyzer separately, so this only bounds the LLM
// request payload (token cost); it never hides a flagged command from analysis.
func limitTranscriptForLLM(commands []string, maxBytes int64) []string {
	if maxBytes < 1 {
		return nil
	}
	out := make([]string, 0, len(commands))
	var used int64
	for _, command := range commands {
		if used > 0 && used+int64(len(command)) > maxBytes {
			break
		}
		out = append(out, command)
		used += int64(len(command))
		if used >= maxBytes {
			break
		}
	}
	return out
}

func nullableString(s string) sql.NullString {
	return sql.NullString{String: s, Valid: s != ""}
}

func (s sessionState) String() string {
	return fmt.Sprintf("%s/%s", s.username, s.id)
}
