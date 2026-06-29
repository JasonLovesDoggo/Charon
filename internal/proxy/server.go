package proxy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"charon/internal/analyzer"
	"charon/internal/commandlog"
	"charon/internal/config"
	"charon/internal/store"

	"github.com/cespare/xxhash/v2"
	"golang.org/x/crypto/ssh"
)

type Server struct {
	hostSigner    ssh.Signer
	authenticator *Authenticator
	store         *store.Store
	logger        *slog.Logger
	rules         []analyzer.Rule
	cfg           config.Config
}

func NewServer(cfg config.Config, st *store.Store, logger *slog.Logger) (*Server, error) {
	authenticator, err := NewAuthenticator(cfg.Users)
	if err != nil {
		return nil, err
	}
	hostSigner, err := LoadHostSigner(cfg.Listen.HostKeyPath)
	if err != nil {
		return nil, err
	}
	rules, err := analyzer.CompileRules(cfg.Analysis.StaticRules)
	if err != nil {
		return nil, err
	}
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(os.Stderr, nil))
	}
	return &Server{
		cfg:           cfg,
		authenticator: authenticator,
		hostSigner:    hostSigner,
		store:         st,
		rules:         rules,
		logger:        logger,
	}, nil
}

func (s *Server) ListenAndServe(ctx context.Context) error {
	var lc net.ListenConfig
	listener, err := lc.Listen(ctx, "tcp", s.cfg.Listen.Address)
	if err != nil {
		return err
	}
	return s.Serve(ctx, listener)
}

func (s *Server) Serve(ctx context.Context, listener net.Listener) error {
	defer listener.Close()

	sessionCtx := context.WithoutCancel(ctx)
	var wg sync.WaitGroup
	defer wg.Wait()
	go func() {
		<-ctx.Done()
		listener.Close()
	}()

	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.handleTCPConn(sessionCtx, conn)
		}()
	}
}

func (s *Server) handleTCPConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	connAuth := s.authenticator.ForConnection()
	serverConfig := &ssh.ServerConfig{
		PublicKeyCallback: connAuth.PublicKeyCallback,
		PasswordCallback:  connAuth.PasswordCallback,
		AuthLogCallback:   connAuth.AuthLogCallback,
		MaxAuthTries:      4,
	}
	serverConfig.AddHostKey(s.hostSigner)

	clientConn, channels, requests, err := ssh.NewServerConn(conn, serverConfig)
	if err != nil {
		s.logger.Info("client ssh handshake failed", "remote", conn.RemoteAddr().String(), "err", err)
		return
	}
	defer clientConn.Close()

	startedAt := time.Now().UTC()
	username := clientConn.User()
	authMethod := clientConn.Permissions.Extensions["auth_method"]
	keyFingerprint := clientConn.Permissions.Extensions["public_key_fingerprint"]
	sessionLog, err := commandlog.Open(s.cfg.Logs.Directory, username, startedAt)
	if err != nil {
		s.logger.Error("session log open failed", "user", username, "err", err)
		return
	}

	state := sessionState{
		id:                   sessionLog.ID,
		username:             username,
		authMethod:           authMethod,
		publicKeyFingerprint: keyFingerprint,
		remoteAddr:           conn.RemoteAddr().String(),
		startedAt:            startedAt,
		rawLogPath:           sessionLog.Path,
	}
	s.createSession(ctx, state)

	timeout, err := s.cfg.Analysis.TimeoutDuration()
	if err != nil {
		timeout = 30 * time.Second
	}
	upstreamConfig, err := UpstreamClientConfig(s.cfg.Upstream, timeout)
	if err != nil {
		s.logger.Error("upstream config failed", "session", state.id, "err", err)
		sessionLog.Close()
		return
	}
	upstreamTCP, err := net.DialTimeout("tcp", s.cfg.Upstream.Address(), timeout)
	if err != nil {
		s.logger.Error("upstream dial failed", "session", state.id, "upstream", s.cfg.Upstream.Address(), "err", err)
		sessionLog.Close()
		return
	}
	upstreamConn, upstreamChannels, upstreamRequests, err := ssh.NewClientConn(upstreamTCP, s.cfg.Upstream.Address(), upstreamConfig)
	if err != nil {
		s.logger.Error("upstream ssh handshake failed", "session", state.id, "upstream", s.cfg.Upstream.Address(), "err", err)
		upstreamTCP.Close()
		sessionLog.Close()
		return
	}
	defer upstreamConn.Close()

	go bridgeGlobalRequests(upstreamConn, requests, s.cfg.Forwarding, s.logger)
	go bridgeGlobalRequests(clientConn, upstreamRequests, s.cfg.Forwarding, s.logger)
	go bridgeNewChannels(upstreamConn, channels, downstreamToUpstream, sessionLog, s.cfg.Forwarding, s.logger)
	go bridgeNewChannels(clientConn, upstreamChannels, upstreamToDownstream, nil, s.cfg.Forwarding, s.logger)

	waitForEitherConnection(clientConn, upstreamConn)
	_ = sessionLog.Close()
	finalizeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	s.finalizeSession(finalizeCtx, state, time.Now().UTC())
}

type sshWaitCloser interface {
	Close() error
	Wait() error
}

func waitForEitherConnection(a sshWaitCloser, b sshWaitCloser) {
	done := make(chan struct{}, 2)
	go func() {
		_ = a.Wait()
		done <- struct{}{}
	}()
	go func() {
		_ = b.Wait()
		done <- struct{}{}
	}()
	<-done
	_ = a.Close()
	_ = b.Close()
	<-done
}

type sessionState struct {
	id                   string
	username             string
	authMethod           string
	publicKeyFingerprint string
	remoteAddr           string
	startedAt            time.Time
	rawLogPath           string
}

func (s *Server) createSession(ctx context.Context, state sessionState) {
	if s.store == nil {
		return
	}
	err := s.store.CreateSession(ctx, store.CreateSessionParams{
		ID:                   state.id,
		Username:             state.username,
		AuthMethod:           state.authMethod,
		PublicKeyFingerprint: nullableString(state.publicKeyFingerprint),
		RemoteAddr:           nullableString(state.remoteAddr),
		UpstreamAddr:         s.cfg.Upstream.Address(),
		StartedAt:            state.startedAt.Format(time.RFC3339Nano),
		RawLogPath:           state.rawLogPath,
		RiskLevel:            nullableString(string(analyzer.RiskNone)),
		Confidence:           nullableString("high"),
	})
	if err != nil {
		s.logger.Error("create session failed", "session", state.id, "err", err)
	}
}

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
	s.enqueueRequesterInvestigation(ctx, state, endedAt, risk)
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

func (s *Server) enqueueAnalysisJob(ctx context.Context, req analyzer.AnalysisRequest) error {
	return analyzer.JobQueue{Store: s.store}.Enqueue(ctx, req)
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
			RuleRiskLevel:        nullableString(string(command.Risk)),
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
		RiskLevel:      nullableString(string(risk)),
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
