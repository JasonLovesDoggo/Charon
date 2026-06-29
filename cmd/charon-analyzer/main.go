package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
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
	cfg, err := config.Load(*configPath)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	logger = newLogger(cfg.LogStyle, os.Stderr)
	if !cfg.Analysis.Enabled {
		return fmt.Errorf("analysis is disabled")
	}
	apiKey := os.Getenv(cfg.Analysis.APIKeyEnv)
	if apiKey == "" {
		return fmt.Errorf("%s is empty", cfg.Analysis.APIKeyEnv)
	}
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

	workers := cfg.Analysis.Workers
	if workers < 1 {
		workers = 1
	}
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		id := *workerID
		if id == "" {
			id = "charon-analyzer"
		}
		id += "-" + strconv.Itoa(i+1)
		worker := analyzer.Worker{
			Queue: analyzer.JobQueue{Store: st},
			Client: analyzer.OpenAICompatible{
				BaseURL:    cfg.Analysis.BaseURL,
				APIKey:     apiKey,
				HTTPClient: &http.Client{Timeout: timeout},
			},
			Logger:             analyzer.StoreLogger{Store: st},
			Sink:               analyzer.StoreSink{Store: st},
			Log:                logger,
			WorkerID:           id,
			LeaseDuration:      timeout + 30*time.Second,
			BacklogLogInterval: backlogInterval,
			WorkerCount:        workers,
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := worker.Run(ctx); err != nil {
				logger.Error("analysis worker stopped", "worker", id, "err", err)
			}
		}()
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
