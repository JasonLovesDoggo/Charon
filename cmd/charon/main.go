package main

import (
	"context"
	"flag"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"charon/internal/config"
	"charon/internal/proxy"
	"charon/internal/store"
)

func main() {
	configPath := flag.String("config", "", "path to TOML config file")
	flag.Parse()
	logger := newLogger("json", os.Stderr)
	if *configPath == "" {
		logger.Error("missing -config")
		os.Exit(2)
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		logger.Error("load config failed", "err", err)
		os.Exit(1)
	}
	logger = newLogger(cfg.LogStyle, os.Stderr)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	st, err := store.Open(ctx, cfg.Database.Path)
	if err != nil {
		logger.Error("open store failed", "err", err)
		os.Exit(1)
	}
	defer st.Close()

	server, err := proxy.NewServer(cfg, st, logger)
	if err != nil {
		logger.Error("create proxy failed", "err", err)
		os.Exit(1)
	}
	logger.Info("starting proxy", "address", cfg.Listen.Address, "upstream", cfg.Upstream.Address(), "analysis_enqueue", cfg.Analysis.Enabled)
	if err := server.ListenAndServe(ctx); err != nil {
		logger.Error("proxy failed", "err", err)
		os.Exit(1)
	}
}

func newLogger(style string, w io.Writer) *slog.Logger {
	if style == "text" {
		return slog.New(slog.NewTextHandler(w, nil))
	}
	return slog.New(slog.NewJSONHandler(w, nil))
}
