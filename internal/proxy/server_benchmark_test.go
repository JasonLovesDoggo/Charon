package proxy

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"charon/internal/config"
	"charon/internal/store"
	"charon/internal/testutil"

	"golang.org/x/crypto/ssh"
)

const proxyThroughputBytes = 1 << 20

func BenchmarkProxyPersistentSSHConnections(b *testing.B) {
	// Capped at 1024: beyond this the loopback client exhausts ephemeral ports
	// ("can't assign requested address"), which is a test-harness limit, not the
	// proxy's. The proxy itself is bounded by memory (~94 KiB/connection) and fds.
	for _, target := range []int{16, 64, 128, 256, 512, 1024} {
		b.Run(fmt.Sprintf("connections_%d", target), func(b *testing.B) {
			b.StopTimer()
			upstream := startExecUpstream(b)
			defer upstream.close()
			bench := startProxyBenchmark(b, upstream)
			defer bench.close(b)

			b.ReportAllocs()
			b.ResetTimer()
			for n := 0; n < b.N; n++ {
				clients := make([]*ssh.Client, 0, target)
				b.StartTimer()
				for len(clients) < target {
					client, err := bench.dial()
					if err != nil {
						b.Logf("dial %d/%d failed: %v", len(clients)+1, target, err)
						break
					}
					clients = append(clients, client)
				}
				b.StopTimer()
				b.ReportMetric(float64(len(clients)), "connections")
				for _, client := range clients {
					_ = client.Close()
				}
				if len(clients) == 0 {
					b.Fatal("opened zero SSH connections")
				}
			}
		})
	}
}

func BenchmarkProxyUploadThroughput(b *testing.B) {
	payload := bytes.Repeat([]byte("a"), proxyThroughputBytes)
	upstream := startThroughputUpstream(b, payload)
	defer upstream.close()
	bench := startProxyBenchmark(b, upstream)
	defer bench.close(b)
	client := bench.mustDial(b)
	defer client.Close()

	b.SetBytes(proxyThroughputBytes)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		session, err := client.NewSession()
		if err != nil {
			b.Fatalf("NewSession() error = %v", err)
		}
		session.Stdin = bytes.NewReader(payload)
		if output, err := session.CombinedOutput(fmt.Sprintf("sink:%d", len(payload))); err != nil {
			b.Fatalf("CombinedOutput(sink) error = %v output=%q", err, output)
		}
	}
}

func BenchmarkProxyDownloadThroughput(b *testing.B) {
	payload := bytes.Repeat([]byte("b"), proxyThroughputBytes)
	upstream := startThroughputUpstream(b, payload)
	defer upstream.close()
	bench := startProxyBenchmark(b, upstream)
	defer bench.close(b)
	client := bench.mustDial(b)
	defer client.Close()

	b.SetBytes(proxyThroughputBytes)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		session, err := client.NewSession()
		if err != nil {
			b.Fatalf("NewSession() error = %v", err)
		}
		output, err := session.CombinedOutput(fmt.Sprintf("source:%d", proxyThroughputBytes))
		if err != nil {
			b.Fatalf("CombinedOutput(source) error = %v", err)
		}
		if len(output) != proxyThroughputBytes {
			b.Fatalf("source output length = %d, want %d", len(output), proxyThroughputBytes)
		}
	}
}

// BenchmarkProxyConcurrentDownloadThroughput measures aggregate proxy throughput
// across N concurrent SSH sessions, each streaming a 1 MiB payload. The reported
// MB/s is the sum across all streams, so it shows where the proxy stops scaling.
func BenchmarkProxyConcurrentDownloadThroughput(b *testing.B) {
	for _, streams := range []int{1, 4, 8, 16, 32} {
		b.Run(fmt.Sprintf("streams_%d", streams), func(b *testing.B) {
			payload := bytes.Repeat([]byte("b"), proxyThroughputBytes)
			upstream := startThroughputUpstream(b, payload)
			defer upstream.close()
			bench := startProxyBenchmark(b, upstream)
			defer bench.close(b)

			clients := make([]*ssh.Client, streams)
			for i := range clients {
				clients[i] = bench.mustDial(b)
				defer clients[i].Close()
			}

			b.SetBytes(proxyThroughputBytes)
			b.ReportAllocs()
			b.ResetTimer()

			var failed atomic.Bool
			var wg sync.WaitGroup
			for s := 0; s < streams; s++ {
				lo := b.N * s / streams
				hi := b.N * (s + 1) / streams
				client := clients[s]
				wg.Add(1)
				go func() {
					defer wg.Done()
					for i := lo; i < hi; i++ {
						session, err := client.NewSession()
						if err != nil {
							failed.Store(true)
							return
						}
						output, err := session.CombinedOutput(fmt.Sprintf("source:%d", proxyThroughputBytes))
						_ = session.Close()
						if err != nil || len(output) != proxyThroughputBytes {
							failed.Store(true)
							return
						}
					}
				}()
			}
			wg.Wait()
			if failed.Load() {
				b.Fatal("a concurrent download stream failed")
			}
		})
	}
}

type proxyBenchmark struct {
	store     *store.Store
	cancel    context.CancelFunc
	serveDone chan error
	addr      string
}

func startProxyBenchmark(tb testing.TB, upstream execUpstream) proxyBenchmark {
	tb.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	dir := tb.TempDir()
	_, proxyHostKeyPath := testutil.WritePrivateKey(tb, dir, "proxy_host")
	st, err := store.Open(ctx, filepath.Join(dir, "charon.db"))
	if err != nil {
		cancel()
		tb.Fatalf("store.Open() error = %v", err)
	}

	host, port := splitHostPort(tb, upstream.addr)
	cfg := config.Defaults()
	cfg.Listen.Address = "127.0.0.1:0"
	cfg.Listen.HostKeyPath = proxyHostKeyPath
	cfg.Logs.Directory = filepath.Join(dir, "logs")
	cfg.Database.Path = filepath.Join(dir, "charon.db")
	cfg.Upstream.Host = host
	cfg.Upstream.Port = port
	cfg.Upstream.Username = "demo"
	cfg.Upstream.Password = "demo"
	cfg.Upstream.HostKeyFingerprint = ssh.FingerprintSHA256(upstream.hostKey.PublicKey())
	cfg.Users = []config.UserConfig{{Username: "alice", PasswordHash: testutil.PasswordHash(tb, "alice")}}
	cfg.Analysis.Enabled = false
	cfg.Correlation.Enabled = false

	server, err := NewServer(cfg, st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		_ = st.Close()
		cancel()
		tb.Fatalf("NewServer() error = %v", err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = st.Close()
		cancel()
		tb.Fatalf("Listen() error = %v", err)
	}
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- server.Serve(ctx, listener)
	}()
	return proxyBenchmark{
		addr:      listener.Addr().String(),
		store:     st,
		cancel:    cancel,
		serveDone: serveDone,
	}
}

func (p proxyBenchmark) dial() (*ssh.Client, error) {
	return ssh.Dial("tcp", p.addr, &ssh.ClientConfig{
		User:            "alice",
		Auth:            []ssh.AuthMethod{ssh.Password("alice")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         10 * time.Second,
	})
}

func (p proxyBenchmark) mustDial(tb testing.TB) *ssh.Client {
	tb.Helper()
	client, err := p.dial()
	if err != nil {
		tb.Fatalf("ssh.Dial(proxy) error = %v", err)
	}
	return client
}

func (p proxyBenchmark) close(tb testing.TB) {
	tb.Helper()
	p.cancel()
	select {
	case err := <-p.serveDone:
		if err != nil {
			tb.Fatalf("Serve() error = %v", err)
		}
	case <-time.After(10 * time.Second):
		tb.Fatal("Serve() did not stop")
	}
	if err := p.store.Close(); err != nil {
		tb.Fatalf("store.Close() error = %v", err)
	}
}

func startThroughputUpstream(tb testing.TB, payload []byte) execUpstream {
	tb.Helper()
	hostKey := testutil.NewSigner(tb)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatalf("Listen() error = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-ctx.Done()
		listener.Close()
	}()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go handleThroughputUpstreamConn(tb, conn, hostKey, payload)
		}
	}()
	return execUpstream{
		addr:    listener.Addr().String(),
		hostKey: hostKey,
		events:  make(chan string, 16),
		close: func() {
			cancel()
			listener.Close()
		},
	}
}

func handleThroughputUpstreamConn(tb testing.TB, conn net.Conn, hostKey ssh.Signer, payload []byte) {
	tb.Helper()
	serverConfig := &ssh.ServerConfig{
		PasswordCallback: func(meta ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if meta.User() == "demo" && string(pass) == "demo" {
				return nil, nil
			}
			return nil, fmt.Errorf("bad credentials")
		},
	}
	serverConfig.AddHostKey(hostKey)
	sshConn, chans, reqs, err := ssh.NewServerConn(conn, serverConfig)
	if err != nil {
		conn.Close()
		return
	}
	defer sshConn.Close()
	go ssh.DiscardRequests(reqs)
	for ch := range chans {
		if ch.ChannelType() != "session" {
			ch.Reject(ssh.UnknownChannelType, "session only")
			continue
		}
		channel, requests, err := ch.Accept()
		if err != nil {
			return
		}
		go handleThroughputRequests(channel, requests, payload)
	}
}

func handleThroughputRequests(channel ssh.Channel, requests <-chan *ssh.Request, payload []byte) {
	defer channel.Close()
	for req := range requests {
		if req.Type != "exec" {
			req.Reply(false, nil)
			continue
		}
		var exec struct {
			Command string
		}
		ssh.Unmarshal(req.Payload, &exec)
		req.Reply(true, nil)
		switch {
		case strings.HasPrefix(exec.Command, "sink:"):
			size, err := strconv.Atoi(strings.TrimPrefix(exec.Command, "sink:"))
			if err == nil {
				_, _ = io.CopyN(io.Discard, channel, int64(size))
			}
		case strings.HasPrefix(exec.Command, "source:"):
			size, err := strconv.Atoi(strings.TrimPrefix(exec.Command, "source:"))
			if err == nil {
				_ = writeRepeated(channel, payload, size)
			}
		}
		channel.SendRequest("exit-status", false, ssh.Marshal(struct {
			Status uint32
		}{Status: 0}))
		return
	}
}

func writeRepeated(w io.Writer, payload []byte, size int) error {
	for size > 0 {
		chunk := payload
		if len(chunk) > size {
			chunk = chunk[:size]
		}
		n, err := w.Write(chunk)
		size -= n
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}
