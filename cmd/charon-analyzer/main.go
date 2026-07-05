package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"sync"
	"syscall"
	"time"

	"charon/internal/analyzer"
	"charon/internal/config"
	"charon/internal/store"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("charon-analyzer", flag.ContinueOnError)
	configPath := fs.String("config", "", "path to TOML config file")
	workerID := fs.String("worker-id", "", "stable worker id prefix")
	if err := fs.Parse(args); err != nil {
		return err
	}
	logger := newLogger("json", os.Stderr)
	if *configPath == "" {
		return fmt.Errorf("missing -config")
	}
	cfg, err := config.LoadAnalyzer(*configPath)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	logger = newLogger(cfg.LogStyle, os.Stderr)
	if !cfg.Analysis.Active() {
		if !cfg.Analysis.Enabled {
			logger.Info("llm analysis disabled", "reason", "analysis.enabled is false")
			return nil
		}
		logger.Info("llm analysis disabled", "reason", "missing api key", "api_key_env", config.AnalyzerAPIKeyEnv)
		return nil
	}
	apiKey := cfg.Analysis.ResolveAPIKey()
	timeout, err := cfg.Analysis.TimeoutDuration()
	if err != nil {
		return fmt.Errorf("analysis timeout: %w", err)
	}
	backlogInterval, err := cfg.Analysis.BackpressureInterval()
	if err != nil {
		return fmt.Errorf("analysis backpressure interval: %w", err)
	}
	st, err := store.Open(ctx, cfg.Database.Path)
	if err != nil {
		return fmt.Errorf("open store: %w", err)
	}
	defer st.Close()

	workers := max(cfg.Analysis.Workers, 1)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		id := *workerID
		if id == "" {
			id = "charon-analyzer"
		}
		id += "-" + strconv.Itoa(i+1)
		worker := analyzer.Worker{
			Queue: analyzer.JobQueue{Store: st},
			Client: analyzer.OpenAICompatibleClient{
				BaseURL: cfg.Analysis.BaseURL,
				APIKey:  apiKey,
				Timeout: timeout,
			},
			Logger:             analyzer.StoreLogger{Store: st},
			Sink:               analyzer.StoreSink{Store: st},
			Analysis:           cfg.Analysis,
			Correlation:        cfg.Correlation,
			Log:                logger,
			WorkerID:           id,
			LeaseDuration:      timeout + 30*time.Second,
			BacklogLogInterval: backlogInterval,
			WorkerCount:        workers,
		}
		wg.Go(func() {
			if err := worker.Run(ctx); err != nil {
				logger.Error("analysis worker stopped", "worker", id, "err", err)
			}
		})
	}
	logger.Info("starting analyzer workers", "workers", workers)
	<-ctx.Done()
	wg.Wait()
	return nil
}

func newLogger(style string, w io.Writer) *slog.Logger {
	if style == "text" {
		return slog.New(slog.NewTextHandler(w, nil))
	}
	return slog.New(slog.NewJSONHandler(w, nil))
}
