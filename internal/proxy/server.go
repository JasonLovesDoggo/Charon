package proxy

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"sync"

	"charon/internal/analyzer"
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
}
