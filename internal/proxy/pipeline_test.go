package proxy

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"charon/internal/analyzer"
	"charon/internal/config"
	"charon/internal/store"
	"charon/internal/testutil"

	"golang.org/x/crypto/ssh"
)

const (
	pipelineCommand         = "mysql --password=hunter2 -e 'select 1'"
	pipelineRedactedCommand = "mysql --password=[REDACTED] -e 'select 1'"
	pipelineSecret          = "hunter2"
)

func TestFullPipelineProxiesRedactsAnalyzesAndCorrelates(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	upstream := startExecUpstream(t)
	defer upstream.close()

	llm := newPipelineLLM(t)
	llmServer := httptest.NewServer(llm)
	defer llmServer.Close()

	dir := t.TempDir()
	proxyHostKey, proxyHostKeyPath := testutil.WritePrivateKey(t, dir, "proxy_host")
	st, err := store.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("store.Open() error = %v", err)
	}
	defer st.Close()

	cfg := pipelineConfig(t, dir, proxyHostKeyPath, upstream, llmServer.URL)
	server, err := NewServer(cfg, st, nil)
	if err != nil {
		t.Fatalf("NewServer() error = %v", err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- server.Serve(ctx, listener)
	}()
	defer func() {
		cancel()
		select {
		case err := <-serveDone:
			if err != nil {
				t.Fatalf("Serve() error = %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("Serve() did not stop")
		}
	}()

	runProxyExec(t, listener.Addr().String(), proxyHostKey, pipelineCommand)
	first := waitForStoredSessionCount(t, ctx, st, "alice", 1)[0]
	waitForAnalysisJob(t, ctx, st, analyzer.JobID(analyzer.AnalysisRequest{
		SessionID: first.ID,
		Scope:     analyzer.ScopeSession,
	}), analyzer.ScopeSession, "queued")

	worker, workerLogs := newPipelineWorker(t, st, cfg)
	if runs := runWorkerUntilIdle(t, ctx, &worker, 5); runs != 1 {
		t.Fatalf("first worker drain ran %d jobs, want 1", runs)
	}
	llm.assertSessionRequestCount(t, 1)
	llm.assertAllRequestsRedacted(t)
	assertSessionAnalysisPersisted(t, ctx, st, first)
	assertSummarySidecar(t, sidecarPath(first.RawLogPath, "llm.summary.json"), "session mysql command risk", analyzer.RiskHigh)
	assertRawLogContains(t, first.RawLogPath, pipelineCommand)
	if !strings.Contains(workerLogs.String(), "session analysis available") {
		t.Fatalf("worker logs = %s, missing session analysis available", workerLogs.String())
	}
	assertAnalysisJobCount(t, ctx, st, analyzer.ScopeRequesterInvestigation, 0)

	runProxyExec(t, listener.Addr().String(), proxyHostKey, pipelineCommand)
	second := waitForNewStoredSession(t, ctx, st, "alice", map[string]bool{first.ID: true})
	waitForAnalysisJob(t, ctx, st, analyzer.JobID(analyzer.AnalysisRequest{
		SessionID: second.ID,
		Scope:     analyzer.ScopeSession,
	}), analyzer.ScopeSession, "queued")

	ran, err := worker.RunOnce(ctx)
	if err != nil {
		t.Fatalf("RunOnce(second session) error = %v", err)
	}
	if !ran {
		t.Fatal("RunOnce(second session) ran = false")
	}
	requesterInvestigationID := second.ID + "-requester"
	requesterJobID := analyzer.JobID(analyzer.AnalysisRequest{
		SessionID: requesterInvestigationID,
		Scope:     analyzer.ScopeRequesterInvestigation,
	})
	assertAnalysisJobCount(t, ctx, st, analyzer.ScopeRequesterInvestigation, 1)
	assertAnalysisJob(t, ctx, st, requesterJobID, analyzer.ScopeRequesterInvestigation, "queued")

	if runs := runWorkerUntilIdle(t, ctx, &worker, 5); runs != 1 {
		t.Fatalf("requester worker drain ran %d jobs, want 1", runs)
	}
	assertAnalysisJob(t, ctx, st, requesterJobID, analyzer.ScopeRequesterInvestigation, "succeeded")
	assertSummarySidecar(t, sidecarPath(second.RawLogPath, "requester.llm.summary.json"), "requester clustered high-risk sessions", analyzer.RiskHigh)
	assertRequesterInvestigationUpdated(t, ctx, st, requesterInvestigationID)
	assertRawLogContains(t, second.RawLogPath, pipelineCommand)
	llm.assertSessionRequestCount(t, 2)
	llm.assertRequesterRequestCount(t, 1)
	llm.assertAllRequestsRedacted(t)
}

func pipelineConfig(t testing.TB, dir string, hostKeyPath string, upstream execUpstream, baseURL string) config.Config {
	t.Helper()
	host, port := splitHostPort(t, upstream.addr)
	cfg := config.Defaults()
	cfg.Listen.Address = "127.0.0.1:0"
	cfg.Listen.HostKeyPath = hostKeyPath
	cfg.Logs.Directory = dir
	cfg.Database.Path = ":memory:"
	cfg.Upstream.Host = host
	cfg.Upstream.Port = port
	cfg.Upstream.Username = "demo"
	cfg.Upstream.Password = "demo"
	cfg.Upstream.HostKeyFingerprint = ssh.FingerprintSHA256(upstream.hostKey.PublicKey())
	cfg.Users = []config.UserConfig{{Username: "alice", PasswordHash: testutil.PasswordHash(t, "alice")}}
	cfg.Analysis.Enabled = true
	cfg.Analysis.APIKey = "test-key"
	cfg.Analysis.BaseURL = baseURL
	return cfg
}

func newPipelineWorker(t testing.TB, st *store.Store, cfg config.Config) (analyzer.Worker, *bytes.Buffer) {
	t.Helper()
	timeout, err := cfg.Analysis.TimeoutDuration()
	if err != nil {
		t.Fatalf("analysis timeout: %v", err)
	}
	backlogInterval, err := cfg.Analysis.BackpressureInterval()
	if err != nil {
		t.Fatalf("analysis backpressure interval: %v", err)
	}
	var logs bytes.Buffer
	workers := max(cfg.Analysis.Workers, 1)
	return analyzer.Worker{
		Queue: analyzer.JobQueue{Store: st},
		Client: analyzer.OpenAICompatibleClient{
			BaseURL: cfg.Analysis.BaseURL,
			APIKey:  cfg.Analysis.ResolveAPIKey(),
			Timeout: timeout,
		},
		Logger:             analyzer.StoreLogger{Store: st},
		Sink:               analyzer.StoreSink{Store: st},
		Analysis:           cfg.Analysis,
		Correlation:        cfg.Correlation,
		Log:                slog.New(slog.NewJSONHandler(&logs, nil)),
		WorkerID:           "charon-analyzer-test-1",
		LeaseDuration:      timeout + 30*time.Second,
		BacklogLogInterval: backlogInterval,
		WorkerCount:        workers,
	}, &logs
}

func runProxyExec(t testing.TB, addr string, hostKey ssh.Signer, command string) {
	t.Helper()
	client, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User:            "alice",
		Auth:            []ssh.AuthMethod{ssh.Password("alice")},
		HostKeyCallback: ssh.FixedHostKey(hostKey.PublicKey()),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatalf("ssh.Dial(proxy) error = %v", err)
	}
	session, err := client.NewSession()
	if err != nil {
		_ = client.Close()
		t.Fatalf("NewSession() error = %v", err)
	}
	output, err := session.CombinedOutput(command)
	if err != nil {
		_ = client.Close()
		t.Fatalf("CombinedOutput() error = %v, output=%q", err, output)
	}
	if want := "ran: " + command + "\n"; string(output) != want {
		_ = client.Close()
		t.Fatalf("output = %q, want %q", output, want)
	}
	_ = client.Close()
}

func runWorkerUntilIdle(t testing.TB, ctx context.Context, worker *analyzer.Worker, maxRuns int) int {
	t.Helper()
	for runs := 0; runs < maxRuns; runs++ {
		ran, err := worker.RunOnce(ctx)
		if err != nil {
			t.Fatalf("RunOnce() error = %v", err)
		}
		if !ran {
			return runs
		}
	}
	t.Fatalf("worker still had ready jobs after %d runs", maxRuns)
	return 0
}

func waitForNewStoredSession(t *testing.T, ctx context.Context, st *store.Store, username string, known map[string]bool) store.Session {
	t.Helper()
	sessions := waitForStoredSessionCount(t, ctx, st, username, len(known)+1)
	for _, session := range sessions {
		if !known[session.ID] {
			return session
		}
	}
	t.Fatalf("no new stored session in %#v", sessions)
	return store.Session{}
}

func waitForStoredSessionCount(t *testing.T, ctx context.Context, st *store.Store, username string, want int) []store.Session {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		sessions, err := st.ListSessionsByUsername(ctx, store.ListSessionsByUsernameParams{
			Username:  username,
			StartedAt: "2026-01-01T00:00:00Z",
			Limit:     10,
		})
		if err != nil && err != sql.ErrNoRows {
			t.Fatalf("ListSessionsByUsername() error = %v", err)
		}
		var ended []store.Session
		for _, session := range sessions {
			if session.EndedAt.Valid {
				ended = append(ended, session)
			}
		}
		if len(ended) >= want {
			return ended
		}
		select {
		case <-deadline:
			t.Fatalf("stored session count = %d, want at least %d", len(ended), want)
		case <-ctx.Done():
			t.Fatalf("context canceled while waiting for stored sessions: %v", ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func assertAnalysisJob(t testing.TB, ctx context.Context, st *store.Store, id string, scope string, status string) store.AnalysisJob {
	t.Helper()
	job, err := st.GetAnalysisJob(ctx, id)
	if err != nil {
		t.Fatalf("GetAnalysisJob(%q) error = %v", id, err)
	}
	if job.Scope != scope {
		t.Fatalf("job %s scope = %q, want %q", id, job.Scope, scope)
	}
	if job.Status != status {
		t.Fatalf("job %s status = %q, want %q", id, job.Status, status)
	}
	return job
}

func waitForAnalysisJob(t testing.TB, ctx context.Context, st *store.Store, id string, scope string, status string) store.AnalysisJob {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		job, err := st.GetAnalysisJob(ctx, id)
		if err == nil {
			if job.Scope != scope {
				t.Fatalf("job %s scope = %q, want %q", id, job.Scope, scope)
			}
			if job.Status == status {
				return job
			}
		} else if err != sql.ErrNoRows {
			t.Fatalf("GetAnalysisJob(%q) error = %v", id, err)
		}
		select {
		case <-deadline:
			t.Fatalf("analysis job %s did not reach status %q", id, status)
		case <-ctx.Done():
			t.Fatalf("context canceled while waiting for analysis job %s: %v", id, ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func assertAnalysisJobCount(t testing.TB, ctx context.Context, st *store.Store, scope string, want int64) {
	t.Helper()
	got, err := st.CountAnalysisJobsByScope(ctx, scope)
	if err != nil {
		t.Fatalf("CountAnalysisJobsByScope(%q) error = %v", scope, err)
	}
	if got != want {
		t.Fatalf("CountAnalysisJobsByScope(%q) = %d, want %d", scope, got, want)
	}
}

func assertSessionAnalysisPersisted(t testing.TB, ctx context.Context, st *store.Store, session store.Session) {
	t.Helper()
	got, err := st.GetSession(ctx, session.ID)
	if err != nil {
		t.Fatalf("GetSession(%q) error = %v", session.ID, err)
	}
	if got.RiskLevel.String != analyzer.RiskHigh.String() || !got.RiskLevel.Valid {
		t.Fatalf("RiskLevel = %#v, want high", got.RiskLevel)
	}
	if got.Confidence.String != "high" || !got.Confidence.Valid {
		t.Fatalf("Confidence = %#v, want high", got.Confidence)
	}
	wantSummaryPath := sidecarPath(session.RawLogPath, "llm.summary.json")
	if !got.SummaryPath.Valid || got.SummaryPath.String != wantSummaryPath {
		t.Fatalf("SummaryPath = %#v, want %q", got.SummaryPath, wantSummaryPath)
	}
}

func assertSummarySidecar(t testing.TB, path string, wantSummary string, wantRisk analyzer.RiskLevel) {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile(%q) error = %v", path, err)
	}
	var result analyzer.AnalysisResult
	if err := json.Unmarshal(body, &result); err != nil {
		t.Fatalf("summary sidecar %q is not an analysis result: %v: %s", path, err, body)
	}
	if result.Summary != wantSummary {
		t.Fatalf("summary sidecar %q summary = %q, want %q", path, result.Summary, wantSummary)
	}
	if result.RiskLevel != wantRisk {
		t.Fatalf("summary sidecar %q risk = %s, want %s", path, result.RiskLevel, wantRisk)
	}
}

func assertRequesterInvestigationUpdated(t testing.TB, ctx context.Context, st *store.Store, id string) {
	t.Helper()
	body, err := st.GetRequesterInvestigationSummary(ctx, id)
	if err != nil {
		t.Fatalf("GetRequesterInvestigationSummary(%q) error = %v", id, err)
	}
	var result analyzer.AnalysisResult
	if err := json.Unmarshal([]byte(body), &result); err != nil {
		t.Fatalf("requester summary_json is not an analysis result: %v: %s", err, body)
	}
	if result.Summary != "requester clustered high-risk sessions" {
		t.Fatalf("requester summary = %q", result.Summary)
	}
	if result.RiskLevel != analyzer.RiskHigh {
		t.Fatalf("requester risk = %s, want high", result.RiskLevel)
	}
}

func assertRawLogContains(t testing.TB, path string, command string) {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile(raw log %q) error = %v", path, err)
	}
	if !strings.Contains(string(body), command) {
		t.Fatalf("raw log %q = %q, missing %q", path, body, command)
	}
	if !strings.Contains(string(body), pipelineSecret) {
		t.Fatalf("raw log %q = %q, missing unredacted secret", path, body)
	}
}

type pipelineLLM struct {
	t        testing.TB
	requests []pipelineLLMRequest
	mu       sync.Mutex
}

type pipelineLLMRequest struct {
	scope string
	body  string
}

func newPipelineLLM(t testing.TB) *pipelineLLM {
	t.Helper()
	return &pipelineLLM{t: t}
}

func (l *pipelineLLM) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		l.fail(w, "method = %s", r.Method)
		return
	}
	if r.URL.Path != "/chat/completions" {
		l.fail(w, "path = %q", r.URL.Path)
		return
	}
	if got := r.Header.Get("Authorization"); got != "Bearer test-key" {
		l.fail(w, "Authorization = %q", got)
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		l.fail(w, "ReadAll() error = %v", err)
		return
	}
	bodyText := string(body)
	if strings.Contains(bodyText, pipelineSecret) {
		l.fail(w, "LLM request leaked secret in body: %s", bodyText)
		return
	}
	var req pipelineChatRequest
	if err := json.Unmarshal(body, &req); err != nil {
		l.fail(w, "Decode(chat request) error = %v", err)
		return
	}
	if req.ResponseFormat.Type != "json_object" {
		l.fail(w, "ResponseFormat.Type = %q", req.ResponseFormat.Type)
		return
	}
	if len(req.Messages) != 2 {
		l.fail(w, "messages = %#v", req.Messages)
		return
	}
	var payload pipelinePromptPayload
	if err := json.Unmarshal([]byte(req.Messages[1].Content), &payload); err != nil {
		l.fail(w, "user prompt payload is not JSON: %v", err)
		return
	}
	if payload.Scope == analyzer.ScopeRequesterInvestigation {
		l.handleRequesterInvestigation(w, bodyText, payload)
		return
	}
	l.handleSession(w, bodyText, payload)
}

func (l *pipelineLLM) handleSession(w http.ResponseWriter, body string, payload pipelinePromptPayload) {
	if payload.Scope != analyzer.ScopeSession {
		l.fail(w, "session payload scope = %q", payload.Scope)
		return
	}
	if len(payload.Commands) != 1 || payload.Commands[0].Command != pipelineRedactedCommand || payload.Commands[0].Index != 1 {
		l.fail(w, "session commands = %#v, want index 1 %q", payload.Commands, pipelineRedactedCommand)
		return
	}
	if !strings.Contains(body, "[REDACTED]") {
		l.fail(w, "session request body missing [REDACTED]: %s", body)
		return
	}
	l.record(pipelineLLMRequest{scope: payload.Scope, body: body})
	l.writeChatCompletion(w, analyzer.AnalysisResult{
		Summary:               "session mysql command risk",
		RiskLevel:             analyzer.RiskHigh,
		Confidence:            "high",
		SensitiveDataObserved: "none",
		Findings: []analyzer.Finding{
			{
				RuleName:         "credential_argument",
				Command:          pipelineRedactedCommand,
				RiskLevel:        analyzer.RiskHigh,
				Evidence:         "credential supplied on the command line",
				Categories:       []string{"credential_access"},
				AttackTechniques: []string{"T1552"},
			},
		},
	})
}

func (l *pipelineLLM) handleRequesterInvestigation(w http.ResponseWriter, body string, payload pipelinePromptPayload) {
	if len(payload.SessionSummaries) != 2 {
		l.fail(w, "requester SessionSummaries = %#v", payload.SessionSummaries)
		return
	}
	if !strings.Contains(body, "session_summaries") {
		l.fail(w, "requester body missing session_summaries: %s", body)
		return
	}
	if !strings.Contains(body, "[REDACTED]") {
		l.fail(w, "requester body missing redacted command facts: %s", body)
		return
	}
	l.record(pipelineLLMRequest{scope: payload.Scope, body: body})
	l.writeChatCompletion(w, analyzer.AnalysisResult{
		Summary:               "requester clustered high-risk sessions",
		RiskLevel:             analyzer.RiskHigh,
		Confidence:            "high",
		SensitiveDataObserved: "none",
		Findings:              []analyzer.Finding{},
	})
}

func (l *pipelineLLM) record(req pipelineLLMRequest) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.requests = append(l.requests, req)
}

func (l *pipelineLLM) writeChatCompletion(w http.ResponseWriter, result analyzer.AnalysisResult) {
	content, err := json.Marshal(result)
	if err != nil {
		l.fail(w, "Marshal(analysis result) error = %v", err)
		return
	}
	response := map[string]any{
		"choices": []map[string]any{
			{
				"message": map[string]string{
					"role":    "assistant",
					"content": string(content),
				},
			},
		},
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(response); err != nil {
		l.t.Errorf("Encode(chat response) error = %v", err)
	}
}

func (l *pipelineLLM) fail(w http.ResponseWriter, format string, args ...any) {
	l.t.Errorf(format, args...)
	http.Error(w, fmt.Sprintf(format, args...), http.StatusInternalServerError)
}

func (l *pipelineLLM) assertSessionRequestCount(t testing.TB, want int) {
	t.Helper()
	if got := l.requestCount(analyzer.ScopeSession); got != want {
		t.Fatalf("session LLM request count = %d, want %d", got, want)
	}
}

func (l *pipelineLLM) assertRequesterRequestCount(t testing.TB, want int) {
	t.Helper()
	if got := l.requestCount(analyzer.ScopeRequesterInvestigation); got != want {
		t.Fatalf("requester LLM request count = %d, want %d", got, want)
	}
}

func (l *pipelineLLM) requestCount(scope string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	var count int
	for _, req := range l.requests {
		if req.scope == scope {
			count++
		}
	}
	return count
}

func (l *pipelineLLM) assertAllRequestsRedacted(t testing.TB) {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.requests) == 0 {
		t.Fatal("LLM received no requests")
	}
	for _, req := range l.requests {
		if !strings.Contains(req.body, "[REDACTED]") {
			t.Fatalf("LLM request for scope %s missing [REDACTED]: %s", req.scope, req.body)
		}
		if strings.Contains(req.body, pipelineSecret) {
			t.Fatalf("LLM request for scope %s leaked secret: %s", req.scope, req.body)
		}
	}
}

type pipelineChatRequest struct {
	ResponseFormat struct {
		Type string `json:"type"`
	} `json:"response_format"`
	Model           string `json:"model"`
	ReasoningEffort string `json:"reasoning_effort"`
	Messages        []struct {
		Role    string `json:"role"`
		Content string `json:"content"`
	} `json:"messages"`
}

type pipelinePromptPayload struct {
	SessionID            string                  `json:"session_id"`
	Username             string                  `json:"username"`
	PublicKeyFingerprint string                  `json:"public_key_fingerprint,omitempty"`
	Scope                string                  `json:"scope,omitempty"`
	Instructions         string                  `json:"instructions"`
	Commands             []pipelinePromptCommand `json:"commands"`
	RuleFindings         []analyzer.Finding      `json:"rule_findings"`
	SessionSummaries     []analyzer.Summary      `json:"session_summaries,omitempty"`
}

type pipelinePromptCommand struct {
	Index   int    `json:"index"`
	Command string `json:"command"`
}
