package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"charon/internal/analyzer"
	"charon/internal/config"
	"charon/internal/store"
	"charon/internal/testutil"
)

func TestFinalizeSessionFlagsOversizedCommand(t *testing.T) {
	ctx := context.Background()
	server, st := newFinalizeTestServer(t, ctx, func(cfg *config.Config) {
		cfg.Analysis.MaxCommandBytes = 4
	})
	defer st.Close()
	state := newFinalizeSession(t, ctx, st, server.cfg.Logs.Directory, "s1", strings.Repeat("a", 20)+"\n")

	server.finalizeSession(ctx, state, time.Date(2026, 7, 3, 12, 1, 0, 0, time.UTC))

	commands, err := st.ListSessionCommands(ctx, state.id)
	if err != nil {
		t.Fatalf("ListSessionCommands() error = %v", err)
	}
	if len(commands) != 1 {
		t.Fatalf("len(commands) = %d: %#v", len(commands), commands)
	}
	if commands[0].CommandRedacted != "aaaa" {
		t.Fatalf("CommandRedacted = %q, want truncated command", commands[0].CommandRedacted)
	}
	if commands[0].RuleRiskLevel.String != analyzer.RiskMedium.String() {
		t.Fatalf("RuleRiskLevel = %#v, want medium", commands[0].RuleRiskLevel)
	}
	if !strings.Contains(commands[0].EvidenceJson, oversizedInputEvidence) {
		t.Fatalf("EvidenceJson = %s, missing oversized evidence", commands[0].EvidenceJson)
	}

	session, err := st.GetSession(ctx, state.id)
	if err != nil {
		t.Fatalf("GetSession() error = %v", err)
	}
	if session.RiskLevel.String != analyzer.RiskMedium.String() {
		t.Fatalf("session RiskLevel = %#v, want medium", session.RiskLevel)
	}
	req := queuedAnalysisRequest(t, ctx, st, state.id)
	if !req.Truncated {
		t.Fatal("AnalysisRequest.Truncated = false")
	}
	if len(req.RuleFindings) != 1 || req.RuleFindings[0].RuleName != oversizedInputRuleName {
		t.Fatalf("RuleFindings = %#v, want oversized_input", req.RuleFindings)
	}
	if req.RuleFindings[0].Command != req.Commands[0] {
		t.Fatalf("oversized finding command = %q, want %q", req.RuleFindings[0].Command, req.Commands[0])
	}
}

func TestFinalizeSessionKeepsDuplicateCommandFindingsSeparate(t *testing.T) {
	ctx := context.Background()
	server, st := newFinalizeTestServer(t, ctx, func(cfg *config.Config) {
		cfg.Analysis.StaticRules = []config.StaticRuleConfig{
			{
				Name:      "shadow",
				Pattern:   `/etc/shadow`,
				RiskLevel: analyzer.RiskHigh.String(),
				Evidence:  "reads shadow",
			},
		}
	})
	defer st.Close()
	state := newFinalizeSession(t, ctx, st, server.cfg.Logs.Directory, "s1", "cat /etc/shadow\ncat /etc/shadow\n")

	server.finalizeSession(ctx, state, time.Date(2026, 7, 3, 12, 1, 0, 0, time.UTC))

	commands, err := st.ListSessionCommands(ctx, state.id)
	if err != nil {
		t.Fatalf("ListSessionCommands() error = %v", err)
	}
	if len(commands) != 2 {
		t.Fatalf("len(commands) = %d: %#v", len(commands), commands)
	}
	for i, command := range commands {
		var evidence []string
		if err := json.Unmarshal([]byte(command.EvidenceJson), &evidence); err != nil {
			t.Fatalf("commands[%d].EvidenceJson decode error = %v: %s", i, err, command.EvidenceJson)
		}
		if len(evidence) != 1 {
			t.Fatalf("commands[%d].EvidenceJson = %#v, want one finding", i, evidence)
		}
	}
	req := queuedAnalysisRequest(t, ctx, st, state.id)
	if len(req.RuleFindings) != 2 {
		t.Fatalf("len(RuleFindings) = %d, want 2: %#v", len(req.RuleFindings), req.RuleFindings)
	}
}

func TestFinalizeSessionAppliesCustomRedactionRules(t *testing.T) {
	ctx := context.Background()
	server, st := newFinalizeTestServer(t, ctx, func(cfg *config.Config) {
		cfg.Analysis.RedactionRules = []config.RedactionRuleConfig{
			{Name: "account", Pattern: `acct-[0-9]+`},
		}
		cfg.Analysis.StaticRules = []config.StaticRuleConfig{
			{
				Name:       "account_echo",
				Pattern:    `acct-[0-9]+`,
				RiskLevel:  analyzer.RiskMedium.String(),
				Evidence:   "acct-123",
				Categories: []string{"credential_access"},
			},
		}
	})
	defer st.Close()
	state := newFinalizeSession(t, ctx, st, server.cfg.Logs.Directory, "s1", "echo acct-123\n")

	server.finalizeSession(ctx, state, time.Date(2026, 7, 3, 12, 1, 0, 0, time.UTC))

	commands, err := st.ListSessionCommands(ctx, state.id)
	if err != nil {
		t.Fatalf("ListSessionCommands() error = %v", err)
	}
	if len(commands) != 1 || commands[0].CommandRedacted != "echo [REDACTED_ACCOUNT]" {
		t.Fatalf("commands = %#v, want custom-redacted command", commands)
	}
	if strings.Contains(commands[0].EvidenceJson, "acct-123") || !strings.Contains(commands[0].EvidenceJson, "[REDACTED_ACCOUNT]") {
		t.Fatalf("EvidenceJson = %s, custom redaction not applied", commands[0].EvidenceJson)
	}
	req := queuedAnalysisRequest(t, ctx, st, state.id)
	if len(req.Commands) != 1 || req.Commands[0] != "echo [REDACTED_ACCOUNT]" {
		t.Fatalf("AnalysisRequest.Commands = %#v", req.Commands)
	}
	if len(req.RuleFindings) != 1 || req.RuleFindings[0].Evidence != "[REDACTED_ACCOUNT]" {
		t.Fatalf("AnalysisRequest.RuleFindings = %#v", req.RuleFindings)
	}
}

func TestFinalizeSessionFlagsCommandCountTruncation(t *testing.T) {
	ctx := context.Background()
	server, st := newFinalizeTestServer(t, ctx, func(cfg *config.Config) {
		cfg.Analysis.MaxCommands = 2
	})
	defer st.Close()
	state := newFinalizeSession(t, ctx, st, server.cfg.Logs.Directory, "s1", "echo 1\necho 2\necho 3\n")

	server.finalizeSession(ctx, state, time.Date(2026, 7, 3, 12, 1, 0, 0, time.UTC))

	session, err := st.GetSession(ctx, state.id)
	if err != nil {
		t.Fatalf("GetSession() error = %v", err)
	}
	if session.RiskLevel.String != analyzer.RiskMedium.String() {
		t.Fatalf("session RiskLevel = %#v, want medium", session.RiskLevel)
	}
	req := queuedAnalysisRequest(t, ctx, st, state.id)
	if !req.Truncated {
		t.Fatal("AnalysisRequest.Truncated = false")
	}
	if len(req.RuleFindings) != 1 || req.RuleFindings[0].RuleName != oversizedInputRuleName {
		t.Fatalf("RuleFindings = %#v, want oversized_input", req.RuleFindings)
	}
}

// A long but otherwise unremarkable session (every command within the per-command
// cap, under the count and raw-byte ceilings) must be stored and scanned in full,
// never flagged oversized just for length. Only the LLM request payload is trimmed
// to its byte budget.
func TestFinalizeSessionLongSessionParsedNotFlagged(t *testing.T) {
	ctx := context.Background()
	server, st := newFinalizeTestServer(t, ctx, func(cfg *config.Config) {
		cfg.Analysis.MaxTranscriptBytes = 12 // tiny LLM budget, must not affect storage
	})
	defer st.Close()
	var raw strings.Builder
	for i := 0; i < 20; i++ {
		fmt.Fprintf(&raw, "echo %02d\n", i)
	}
	state := newFinalizeSession(t, ctx, st, server.cfg.Logs.Directory, "s1", raw.String())

	server.finalizeSession(ctx, state, time.Date(2026, 7, 3, 12, 1, 0, 0, time.UTC))

	commands, err := st.ListSessionCommands(ctx, state.id)
	if err != nil {
		t.Fatalf("ListSessionCommands() error = %v", err)
	}
	if len(commands) != 20 {
		t.Fatalf("stored commands = %d, want all 20", len(commands))
	}
	session, err := st.GetSession(ctx, state.id)
	if err != nil {
		t.Fatalf("GetSession() error = %v", err)
	}
	if session.RiskLevel.String != analyzer.RiskNone.String() {
		t.Fatalf("session RiskLevel = %#v, want none", session.RiskLevel)
	}
	req := queuedAnalysisRequest(t, ctx, st, state.id)
	if req.Truncated {
		t.Fatal("AnalysisRequest.Truncated = true, long session must not be flagged")
	}
	for _, finding := range req.RuleFindings {
		if finding.RuleName == oversizedInputRuleName {
			t.Fatalf("unexpected oversized_input finding on a long clean session")
		}
	}
	if len(req.Commands) == 0 || len(req.Commands) >= len(commands) {
		t.Fatalf("LLM Commands = %d, want a non-empty subset of the %d stored", len(req.Commands), len(commands))
	}
}

func TestFinalizeSessionEndsSessionWhenRawLogCannotOpen(t *testing.T) {
	ctx := context.Background()
	server, st := newFinalizeTestServer(t, ctx, nil)
	defer st.Close()
	state := newFinalizeSession(t, ctx, st, server.cfg.Logs.Directory, "s1", "whoami\n")
	if err := os.Remove(state.rawLogPath); err != nil {
		t.Fatalf("Remove(raw log) error = %v", err)
	}
	endedAt := time.Date(2026, 7, 3, 12, 1, 0, 0, time.UTC)

	server.finalizeSession(ctx, state, endedAt)

	session, err := st.GetSession(ctx, state.id)
	if err != nil {
		t.Fatalf("GetSession() error = %v", err)
	}
	if !session.EndedAt.Valid {
		t.Fatal("EndedAt.Valid = false")
	}
	if session.EndedAt.String != endedAt.Format(time.RFC3339Nano) {
		t.Fatalf("EndedAt = %q, want %q", session.EndedAt.String, endedAt.Format(time.RFC3339Nano))
	}
	if session.RiskLevel.String != analyzer.RiskNone.String() {
		t.Fatalf("RiskLevel = %#v, want none", session.RiskLevel)
	}
}

func newFinalizeTestServer(t *testing.T, ctx context.Context, configure func(*config.Config)) (*Server, *store.Store) {
	t.Helper()
	dir := t.TempDir()
	_, hostKeyPath := testutil.WritePrivateKey(t, dir, "proxy_host")
	cfg := config.Defaults()
	cfg.Listen.HostKeyPath = hostKeyPath
	cfg.Logs.Directory = dir
	cfg.Database.Path = ":memory:"
	cfg.Users = []config.UserConfig{{Username: "alice", PasswordHash: testutil.PasswordHash(t, "alice")}}
	cfg.Analysis.Enabled = true
	cfg.Analysis.APIKey = "test-key"
	if configure != nil {
		configure(&cfg)
	}
	st, err := store.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("store.Open() error = %v", err)
	}
	server, err := NewServer(cfg, st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		st.Close()
		t.Fatalf("NewServer() error = %v", err)
	}
	return server, st
}

func newFinalizeSession(t *testing.T, ctx context.Context, st *store.Store, dir string, id string, raw string) sessionState {
	t.Helper()
	rawPath := filepath.Join(dir, id+".stdin.raw")
	if err := os.WriteFile(rawPath, []byte(raw), 0o600); err != nil {
		t.Fatalf("WriteFile(raw log) error = %v", err)
	}
	state := sessionState{
		id:         id,
		username:   "alice",
		authMethod: "password",
		startedAt:  time.Date(2026, 7, 3, 12, 0, 0, 0, time.UTC),
		rawLogPath: rawPath,
	}
	err := st.CreateSession(ctx, store.CreateSessionParams{
		ID:           state.id,
		Username:     state.username,
		AuthMethod:   state.authMethod,
		UpstreamAddr: "upstream:22",
		StartedAt:    state.startedAt.Format(time.RFC3339Nano),
		RawLogPath:   state.rawLogPath,
		RiskLevel:    nullableString(analyzer.RiskNone.String()),
	})
	if err != nil {
		t.Fatalf("CreateSession() error = %v", err)
	}
	return state
}

func queuedAnalysisRequest(t *testing.T, ctx context.Context, st *store.Store, sessionID string) analyzer.AnalysisRequest {
	t.Helper()
	job, err := st.GetAnalysisJob(ctx, analyzer.JobID(analyzer.AnalysisRequest{
		SessionID: sessionID,
		Scope:     analyzer.ScopeSession,
	}))
	if err != nil {
		t.Fatalf("GetAnalysisJob() error = %v", err)
	}
	var req analyzer.AnalysisRequest
	if err := json.Unmarshal([]byte(job.RequestJson), &req); err != nil {
		t.Fatalf("RequestJson decode error = %v: %s", err, job.RequestJson)
	}
	return req
}
