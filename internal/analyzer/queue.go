package analyzer

import (
	"context"
	"encoding/json"
	"os"
	"sync"
	"time"
)

type Event struct {
	SessionID   string `json:"session_id,omitempty"`
	Event       string `json:"event"`
	PayloadJSON string `json:"payload_json,omitempty"`
	CreatedAt   string `json:"created_at"`
	QueueDepth  int    `json:"queue_depth,omitempty"`
	QueueSize   int    `json:"queue_size,omitempty"`
	Workers     int    `json:"workers,omitempty"`
}

type EventLogger interface {
	LogAnalyzerEvent(ctx context.Context, event Event) error
}

type ResultSink interface {
	SaveAnalysisResult(ctx context.Context, req AnalysisRequest, result AnalysisResult) error
}

type Queue struct {
	client       Client
	logger       EventLogger
	resultSink   ResultSink
	jobs         chan AnalysisRequest
	now          func() time.Time
	cancel       context.CancelFunc
	wg           sync.WaitGroup
	workers      int
	backpressure time.Duration
	stopOnce     sync.Once
}

func NewQueue(client Client, logger EventLogger, workers int, queueSize int, backpressure time.Duration) *Queue {
	if workers < 1 {
		workers = 1
	}
	if queueSize < 1 {
		queueSize = 1
	}
	if backpressure <= 0 {
		backpressure = 30 * time.Second
	}
	return &Queue{
		client:       client,
		logger:       logger,
		jobs:         make(chan AnalysisRequest, queueSize),
		workers:      workers,
		backpressure: backpressure,
		now:          time.Now,
	}
}

func (q *Queue) SetResultSink(sink ResultSink) {
	q.resultSink = sink
}

func (q *Queue) Start(ctx context.Context) {
	ctx, q.cancel = context.WithCancel(ctx)
	for i := 0; i < q.workers; i++ {
		q.wg.Add(1)
		go q.worker(ctx)
	}
	q.wg.Add(1)
	go q.monitor(ctx)
}

func (q *Queue) Stop() {
	q.stopOnce.Do(func() {
		if q.cancel != nil {
			q.cancel()
		}
		close(q.jobs)
		q.wg.Wait()
	})
}

func (q *Queue) Enqueue(ctx context.Context, req AnalysisRequest) bool {
	select {
	case q.jobs <- req:
		return true
	default:
		q.log(ctx, Event{
			SessionID:  req.SessionID,
			Event:      "analysis_skipped_queue_full",
			QueueDepth: len(q.jobs),
			QueueSize:  cap(q.jobs),
			Workers:    q.workers,
		})
		return false
	}
}

func (q *Queue) worker(ctx context.Context) {
	defer q.wg.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case req, ok := <-q.jobs:
			if !ok {
				return
			}
			result, err := q.client.Analyze(ctx, req)
			event := Event{
				SessionID:  req.SessionID,
				QueueDepth: len(q.jobs),
				QueueSize:  cap(q.jobs),
				Workers:    q.workers,
			}
			if err != nil {
				event.Event = "analysis_failed"
				event.PayloadJSON = jsonPayload(map[string]string{"error": err.Error()})
				if req.SummaryPath != "" {
					writeAtomic(req.SummaryPath+".error.json", []byte(event.PayloadJSON+"\n"))
				}
			} else {
				event.Event = "analysis_completed"
				event.PayloadJSON = jsonPayload(result)
				if req.SummaryPath != "" {
					writeAtomic(req.SummaryPath, []byte(event.PayloadJSON+"\n"))
				}
				if q.resultSink != nil {
					if err := q.resultSink.SaveAnalysisResult(ctx, req, result); err != nil {
						q.log(ctx, Event{
							SessionID:   req.SessionID,
							Event:       "analysis_result_persist_failed",
							QueueDepth:  len(q.jobs),
							QueueSize:   cap(q.jobs),
							Workers:     q.workers,
							PayloadJSON: jsonPayload(map[string]string{"error": err.Error()}),
						})
					}
				}
			}
			q.log(ctx, event)
		}
	}
}

func (q *Queue) monitor(ctx context.Context) {
	defer q.wg.Done()
	ticker := time.NewTicker(q.backpressure)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if len(q.jobs) < cap(q.jobs) {
				continue
			}
			q.log(ctx, Event{
				Event:       "analysis_backpressure",
				QueueDepth:  len(q.jobs),
				QueueSize:   cap(q.jobs),
				Workers:     q.workers,
				PayloadJSON: jsonPayload(map[string]string{"recommendation": "increase_workers"}),
			})
		}
	}
}

func (q *Queue) log(ctx context.Context, event Event) {
	if q.logger == nil {
		return
	}
	event.CreatedAt = q.now().UTC().Format(time.RFC3339Nano)
	_ = q.logger.LogAnalyzerEvent(ctx, event)
}

func jsonPayload(v any) string {
	body, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	return string(body)
}

func writeAtomic(path string, body []byte) {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, body, 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, path)
}
