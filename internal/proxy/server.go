package proxy

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"charon/internal/analyzer"
	"charon/internal/commandlog"
	"charon/internal/config"
	"charon/internal/store"

	"golang.org/x/crypto/ssh"
)

type Server struct {
	cfg           config.Config
	authenticator *Authenticator
	hostSigner    ssh.Signer
	store         *store.Store
	analyzer      *analyzer.Queue
	rules         []analyzer.Rule
	logger        *slog.Logger
}

func NewServer(cfg config.Config, st *store.Store, queue *analyzer.Queue, logger *slog.Logger) (*Server, error) {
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
		logger = slog.New(slog.NewTextHandler(os.Stderr, nil))
	}
	return &Server{
		cfg:           cfg,
		authenticator: authenticator,
		hostSigner:    hostSigner,
		store:         st,
		analyzer:      queue,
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
			s.handleTCPConn(ctx, conn)
		}()
	}
}

func (s *Server) handleTCPConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	serverConfig := &ssh.ServerConfig{
		PublicKeyCallback: s.authenticator.PublicKeyCallback,
		PasswordCallback:  s.authenticator.PasswordCallback,
		AuthLogCallback:   s.authenticator.AuthLogCallback,
		MaxAuthTries:      4,
	}
	serverConfig.AddHostKey(s.hostSigner)

	clientConn, channels, requests, err := ssh.NewServerConn(conn, serverConfig)
	if err != nil {
		s.logger.Info("client ssh handshake failed", "remote", conn.RemoteAddr().String(), "error", err)
		return
	}
	defer clientConn.Close()

	startedAt := time.Now().UTC()
	username := clientConn.User()
	authMethod := clientConn.Permissions.Extensions["auth_method"]
	keyFingerprint := clientConn.Permissions.Extensions["public_key_fingerprint"]
	sessionLog, err := commandlog.Open(s.cfg.Logs.Directory, username, startedAt)
	if err != nil {
		s.logger.Error("session log open failed", "user", username, "error", err)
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
		s.logger.Error("upstream config failed", "session", state.id, "error", err)
		sessionLog.Close()
		return
	}
	upstreamTCP, err := net.DialTimeout("tcp", s.cfg.Upstream.Address(), timeout)
	if err != nil {
		s.logger.Error("upstream dial failed", "session", state.id, "upstream", s.cfg.Upstream.Address(), "error", err)
		sessionLog.Close()
		return
	}
	upstreamConn, upstreamChannels, upstreamRequests, err := ssh.NewClientConn(upstreamTCP, s.cfg.Upstream.Address(), upstreamConfig)
	if err != nil {
		s.logger.Error("upstream ssh handshake failed", "session", state.id, "upstream", s.cfg.Upstream.Address(), "error", err)
		upstreamTCP.Close()
		sessionLog.Close()
		return
	}
	defer upstreamConn.Close()

	go bridgeGlobalRequests(upstreamConn, requests, s.cfg.Forwarding, s.logger)
	go bridgeGlobalRequests(clientConn, upstreamRequests, s.cfg.Forwarding, s.logger)
	go bridgeNewChannels(upstreamConn, channels, sessionLog, s.cfg.Forwarding, s.logger)
	go bridgeNewChannels(clientConn, upstreamChannels, nil, s.cfg.Forwarding, s.logger)

	_ = clientConn.Wait()
	_ = sessionLog.Close()
	s.finalizeSession(ctx, state, time.Now().UTC())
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
		s.logger.Error("create session failed", "session", state.id, "error", err)
	}
}

func (s *Server) finalizeSession(ctx context.Context, state sessionState, endedAt time.Time) {
	raw, err := os.ReadFile(state.rawLogPath)
	if err != nil {
		s.logger.Error("read raw session log failed", "session", state.id, "error", err)
		return
	}
	commands := commandlog.ExtractCommands(raw)
	commandTexts := make([]string, 0, len(commands))
	for _, command := range commands {
		commandTexts = append(commandTexts, command.Text)
	}
	findings := analyzer.ApplyRules(s.rules, commandTexts)
	risk := analyzer.MaxRisk(findings)
	commandLogPath, err := writeCommandSidecar(state.rawLogPath, commands, findings)
	if err != nil {
		s.logger.Error("write command sidecar failed", "session", state.id, "error", err)
	}
	s.persistSessionFacts(ctx, state, endedAt, commands, findings, risk, commandLogPath)
	if s.analyzer != nil && s.cfg.Analysis.Enabled {
		s.analyzer.Enqueue(ctx, analyzer.AnalysisRequest{
			SessionID:            state.id,
			Username:             state.username,
			PublicKeyFingerprint: state.publicKeyFingerprint,
			Commands:             commandTexts,
			RuleFindings:         findings,
			Model:                s.cfg.Analysis.Screener.Model,
			ReasoningEffort:      s.cfg.Analysis.Screener.ReasoningEffort,
			SummaryPath:          sidecarPath(state.rawLogPath, "llm.summary.json"),
		})
	}
}

func (s *Server) persistSessionFacts(ctx context.Context, state sessionState, endedAt time.Time, commands []commandlog.Command, findings []analyzer.Finding, risk analyzer.RiskLevel, commandLogPath string) {
	if s.store == nil {
		return
	}
	for _, command := range commands {
		err := s.store.InsertCommand(ctx, store.InsertCommandParams{
			SessionID:            state.id,
			Ordinal:              int64(command.Ordinal),
			CommandRedacted:      analyzer.Redact(command.Text),
			CommandHash:          commandHash(command.Text),
			StartedAt:            nullableString(state.startedAt.Format(time.RFC3339Nano)),
			RuleRiskLevel:        nullableString(string(riskForCommand(command.Text, findings))),
			CategoriesJson:       findingsJSON(categoriesForCommand(command.Text, findings)),
			AttackTechniquesJson: findingsJSON(techniquesForCommand(command.Text, findings)),
			EvidenceJson:         findingsJSON(evidenceForCommand(command.Text, findings)),
		})
		if err != nil {
			s.logger.Error("insert command failed", "session", state.id, "error", err)
		}
	}
	summaryPath := sidecarPath(state.rawLogPath, "summary.json")
	summaryJSON := findingsJSON(map[string]any{
		"summary":       "static analysis completed",
		"risk_level":    risk,
		"command_count": len(commands),
		"findings":      findings,
	})
	factsJSON := findingsJSON(map[string]any{
		"commands": commandTexts(commands),
		"findings": findings,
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
		s.logger.Error("end session failed", "session", state.id, "error", err)
	}
}

func writeCommandSidecar(rawPath string, commands []commandlog.Command, findings []analyzer.Finding) (string, error) {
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
			"command_redacted":  analyzer.Redact(command.Text),
			"command_hash":      commandHash(command.Text),
			"risk_level":        riskForCommand(command.Text, findings),
			"categories":        categoriesForCommand(command.Text, findings),
			"attack_techniques": techniquesForCommand(command.Text, findings),
			"evidence":          evidenceForCommand(command.Text, findings),
		}); err != nil {
			return "", err
		}
	}
	return path, nil
}

func commandTexts(commands []commandlog.Command) []string {
	out := make([]string, 0, len(commands))
	for _, command := range commands {
		out = append(out, analyzer.Redact(command.Text))
	}
	return out
}

func sidecarPath(rawPath string, suffix string) string {
	ext := filepath.Ext(rawPath)
	return rawPath[:len(rawPath)-len(ext)] + "." + suffix
}

func commandHash(command string) string {
	sum := sha256.Sum256([]byte(command))
	return hex.EncodeToString(sum[:])
}

func riskForCommand(command string, findings []analyzer.Finding) analyzer.RiskLevel {
	var matches []analyzer.Finding
	for _, finding := range findings {
		if finding.Command == command {
			matches = append(matches, finding)
		}
	}
	return analyzer.MaxRisk(matches)
}

func categoriesForCommand(command string, findings []analyzer.Finding) []string {
	var out []string
	for _, finding := range findings {
		if finding.Command == command {
			out = append(out, finding.Categories...)
		}
	}
	return out
}

func techniquesForCommand(command string, findings []analyzer.Finding) []string {
	var out []string
	for _, finding := range findings {
		if finding.Command == command {
			out = append(out, finding.AttackTechniques...)
		}
	}
	return out
}

func evidenceForCommand(command string, findings []analyzer.Finding) []string {
	var out []string
	for _, finding := range findings {
		if finding.Command == command {
			out = append(out, finding.Evidence)
		}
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

func nullableString(s string) sql.NullString {
	return sql.NullString{String: s, Valid: s != ""}
}

func (s sessionState) String() string {
	return fmt.Sprintf("%s/%s", s.username, s.id)
}
