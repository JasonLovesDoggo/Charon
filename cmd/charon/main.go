package main

import (
	"context"
	"flag"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"charon/internal/analyzer"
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

	var queue *analyzer.Queue
	if cfg.Analysis.Enabled {
		apiKey := os.Getenv(cfg.Analysis.APIKeyEnv)
		if apiKey == "" {
			logger.Warn("analysis disabled because api key env is empty", "env", cfg.Analysis.APIKeyEnv)
		} else {
			timeout, err := cfg.Analysis.TimeoutDuration()
			if err != nil {
				logger.Error("invalid analysis timeout", "err", err)
				os.Exit(1)
			}
			backpressure, err := cfg.Analysis.BackpressureInterval()
			if err != nil {
				logger.Error("invalid backpressure interval", "err", err)
				os.Exit(1)
			}
			queue = analyzer.NewQueue(
				analyzer.OpenAICompatible{
					BaseURL:    cfg.Analysis.BaseURL,
					APIKey:     apiKey,
					HTTPClient: &http.Client{Timeout: timeout},
				},
				analyzer.StoreLogger{Store: st},
				cfg.Analysis.Workers,
				cfg.Analysis.QueueSize,
				backpressure,
			)
			queue.SetResultSink(analyzer.StoreSink{Store: st})
			queue.Start(ctx)
			defer queue.Stop()
		}
	}

	server, err := proxy.NewServer(cfg, st, queue, logger)
	if err != nil {
		logger.Error("create proxy failed", "err", err)
		os.Exit(1)
	}
	logger.Info("starting proxy", "address", cfg.Listen.Address, "upstream", cfg.Upstream.Address())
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
