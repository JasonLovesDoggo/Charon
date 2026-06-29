package analyzer

import (
	"context"
	"fmt"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"charon/internal/store"
)

func BenchmarkJobQueueClaimScaling(b *testing.B) {
	for _, workers := range []int{1, 2, 4, 8, 16, 32} {
		b.Run(fmt.Sprintf("workers_%d", workers), func(b *testing.B) {
			ctx := context.Background()
			st, err := store.Open(ctx, filepath.Join(b.TempDir(), "queue.db"))
			if err != nil {
				b.Fatalf("store.Open() error = %v", err)
			}
			defer st.Close()

			queue := JobQueue{Store: st}
			for i := 0; i < b.N; i++ {
				err := queue.Enqueue(ctx, AnalysisRequest{
					SessionID: fmt.Sprintf("session-%d", i),
					Scope:     ScopeSession,
					Model:     "qwen/qwen3.6-flash",
					Commands:  []string{"whoami"},
				})
				if err != nil {
					b.Fatalf("Enqueue(%d) error = %v", i, err)
				}
			}

			ctx, cancel := context.WithCancel(ctx)
			defer cancel()
			var claimed atomic.Int64
			var firstErr error
			var errOnce sync.Once
			setErr := func(err error) {
				errOnce.Do(func() {
					firstErr = err
					cancel()
				})
			}

			b.ReportAllocs()
			b.ReportMetric(float64(workers), "workers")
			b.ResetTimer()
			var wg sync.WaitGroup
			for worker := 0; worker < workers; worker++ {
				wg.Add(1)
				go func(worker int) {
					defer wg.Done()
					workerID := fmt.Sprintf("worker-%d", worker)
					for ctx.Err() == nil {
						if claimed.Load() >= int64(b.N) {
							return
						}
						job, ok, err := queue.Claim(ctx, workerID, time.Minute)
						if err != nil {
							setErr(fmt.Errorf("claim: %w", err))
							return
						}
						if !ok {
							runtime.Gosched()
							continue
						}
						if err := queue.Complete(ctx, job.Row.ID); err != nil {
							setErr(fmt.Errorf("complete: %w", err))
							return
						}
						claimed.Add(1)
					}
				}(worker)
			}
			wg.Wait()
			b.StopTimer()

			if firstErr != nil {
				b.Fatal(firstErr)
			}
			if got := claimed.Load(); got != int64(b.N) {
				b.Fatalf("claimed %d jobs, want %d", got, b.N)
			}
		})
	}
}
