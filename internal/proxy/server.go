package proxy

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"sync"
	"time"

	"charon/internal/analyzer"
	"charon/internal/commandlog"
	"charon/internal/config"
	"charon/internal/store"

	"golang.org/x/crypto/ssh"
)

type Server struct {
	hostSigner             ssh.Signer
	authenticator          *Authenticator
	store                  *store.Store
	logger                 *slog.Logger
	rules                  []analyzer.Rule
	redactor               *analyzer.Redactor
	cfg                    config.Config
	clientHandshakeTimeout time.Duration
}

const defaultClientHandshakeTimeout = 30 * time.Second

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
	redactor, err := analyzer.NewRedactor(cfg.Analysis.RedactionRules)
	if err != nil {
		return nil, err
	}
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(os.Stderr, nil))
	}
	return &Server{
		cfg:                    cfg,
		authenticator:          authenticator,
		hostSigner:             hostSigner,
		store:                  st,
		rules:                  rules,
		redactor:               redactor,
		logger:                 logger,
		clientHandshakeTimeout: defaultClientHandshakeTimeout,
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
		wg.Go(func() {
			s.handleTCPConn(sessionCtx, conn)
		})
	}
}

// handleTCPConn runs one proxied SSH connection end to end: authenticate the
// client against us, open a matching connection to the single upstream, bridge
// the two in both directions while logging the client's stdin, and finalize the
// session (extraction, rules, analysis enqueue) once either side hangs up. Any
// failure before the bridge is up still finalizes the session row via
// abortSession so it never lingers with a NULL ended_at.
func (s *Server) handleTCPConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()

	// Phase 1: complete the SSH handshake with the client (we are the server here).
	serverConfig := &ssh.ServerConfig{
		PublicKeyCallback: s.authenticator.PublicKeyCallback,
		PasswordCallback:  s.authenticator.PasswordCallback,
		MaxAuthTries:      4,
	}
	serverConfig.AddHostKey(s.hostSigner)

	if s.clientHandshakeTimeout > 0 {
		if err := conn.SetDeadline(time.Now().Add(s.clientHandshakeTimeout)); err != nil {
			s.logger.Error("set client ssh handshake deadline failed", "remote", conn.RemoteAddr().String(), "err", err)
			return
		}
	}
	clientConn, channels, requests, err := ssh.NewServerConn(conn, serverConfig)
	if err != nil {
		s.logger.Info("client ssh handshake failed", "remote", conn.RemoteAddr().String(), "err", err)
		return
	}
	defer clientConn.Close()
	if s.clientHandshakeTimeout > 0 {
		if err := conn.SetDeadline(time.Time{}); err != nil {
			s.logger.Error("clear client ssh handshake deadline failed", "remote", conn.RemoteAddr().String(), "err", err)
			return
		}
	}

	// Phase 2: open the per-session stdin log and record the session row. From
	// here on, error paths must abortSession so the row gets an ended_at.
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

	// Phase 3: dial and handshake to the upstream as a client. abortCtx is
	// detached from ctx so that a proxy shutdown mid-connection still lets us
	// write the terminal session row.
	abortCtx := context.WithoutCancel(ctx)
	timeout, err := s.cfg.Upstream.TimeoutDuration()
	if err != nil {
		s.logger.Error("upstream timeout invalid", "session", state.id, "err", err)
		sessionLog.Close()
		s.abortSession(abortCtx, state, time.Now().UTC())
		return
	}
	upstreamConfig, err := UpstreamClientConfig(s.cfg.Upstream, timeout)
	if err != nil {
		s.logger.Error("upstream config failed", "session", state.id, "err", err)
		sessionLog.Close()
		s.abortSession(abortCtx, state, time.Now().UTC())
		return
	}
	upstreamTCP, err := net.DialTimeout("tcp", s.cfg.Upstream.Address(), timeout)
	if err != nil {
		s.logger.Error("upstream dial failed", "session", state.id, "upstream", s.cfg.Upstream.Address(), "err", err)
		sessionLog.Close()
		s.abortSession(abortCtx, state, time.Now().UTC())
		return
	}
	upstreamConn, upstreamChannels, upstreamRequests, err := ssh.NewClientConn(upstreamTCP, s.cfg.Upstream.Address(), upstreamConfig)
	if err != nil {
		s.logger.Error("upstream ssh handshake failed", "session", state.id, "upstream", s.cfg.Upstream.Address(), "err", err)
		upstreamTCP.Close()
		sessionLog.Close()
		s.abortSession(abortCtx, state, time.Now().UTC())
		return
	}
	defer upstreamConn.Close()

	// Phase 4: bridge both directions. Global requests and new channels are
	// forwarded each way; only the client->upstream direction tees stdin into the
	// session log (the nil arg on the reverse direction).
	go bridgeGlobalRequests(upstreamConn, requests, s.cfg.Forwarding, s.logger)
	go bridgeGlobalRequests(clientConn, upstreamRequests, s.cfg.Forwarding, s.logger)
	go bridgeNewChannels(upstreamConn, channels, downstreamToUpstream, sessionLog, s.cfg.Forwarding, s.logger)
	go bridgeNewChannels(clientConn, upstreamChannels, upstreamToDownstream, nil, s.cfg.Forwarding, s.logger)

	// Phase 5: when either side closes, tear down and finalize. finalizeCtx is
	// detached from ctx (so a shutdown does not abort analysis mid-write) but
	// bounded to 30s so teardown can never hang the connection goroutine.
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
	aDone := make(chan struct{})
	go func() {
		_ = a.Wait()
		_ = b.Close()
		close(aDone)
	}()
	_ = b.Wait()
	_ = b.Close()
	_ = a.Close()
	<-aDone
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
		RiskLevel:            nullableString(analyzer.RiskNone.String()),
	})
	if err != nil {
		s.logger.Error("create session failed", "session", state.id, "err", err)
	}
}
