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
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(os.Stderr, nil))
	}
	return &Server{
		cfg:                    cfg,
		authenticator:          authenticator,
		hostSigner:             hostSigner,
		store:                  st,
		rules:                  rules,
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
		RiskLevel:            nullableString(analyzer.RiskNone.String()),
		Confidence:           nullableString("high"),
	})
	if err != nil {
		s.logger.Error("create session failed", "session", state.id, "err", err)
	}
}
