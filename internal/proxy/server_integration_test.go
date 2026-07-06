package proxy

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"charon/internal/config"
	"charon/internal/store"
	"charon/internal/testutil"

	"golang.org/x/crypto/ssh"
)

func TestServerProxiesExecAndLogsCommand(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	upstream := startExecUpstream(t)
	defer upstream.close()
	dir := t.TempDir()
	proxyHostKey, proxyHostKeyPath := testutil.WritePrivateKey(t, dir, "proxy_host")
	st, err := store.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("store.Open() error = %v", err)
	}
	defer st.Close()

	host, port := splitHostPort(t, upstream.addr)
	cfg := config.Defaults()
	cfg.Listen.Address = "127.0.0.1:0"
	cfg.Listen.HostKeyPath = proxyHostKeyPath
	cfg.Logs.Directory = dir
	cfg.Database.Path = ":memory:"
	cfg.Upstream.Host = host
	cfg.Upstream.Port = port
	cfg.Upstream.Username = "demo"
	cfg.Upstream.Password = "demo"
	cfg.Upstream.HostKeyFingerprint = ssh.FingerprintSHA256(upstream.hostKey.PublicKey())
	cfg.Users = []config.UserConfig{{Username: "alice", Password: "alice"}}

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

	client, err := ssh.Dial("tcp", listener.Addr().String(), &ssh.ClientConfig{
		User:            "alice",
		Auth:            []ssh.AuthMethod{ssh.Password("alice")},
		HostKeyCallback: ssh.FixedHostKey(proxyHostKey.PublicKey()),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatalf("ssh.Dial(proxy) error = %v", err)
	}
	session, err := client.NewSession()
	if err != nil {
		t.Fatalf("NewSession() error = %v", err)
	}
	output, err := session.CombinedOutput("whoami")
	if err != nil {
		t.Fatalf("CombinedOutput() error = %v, output=%q", err, output)
	}
	if string(output) != "ran: whoami\n" {
		t.Fatalf("output = %q", output)
	}
	client.Close()

	proxied := waitForStoredSession(t, ctx, st)
	raw, err := os.ReadFile(proxied.RawLogPath)
	if err != nil {
		t.Fatalf("ReadFile(raw log) error = %v", err)
	}
	if !strings.Contains(string(raw), "whoami\n") {
		t.Fatalf("raw log = %q", raw)
	}
	commands, err := st.ListSessionCommands(ctx, proxied.ID)
	if err != nil {
		t.Fatalf("ListSessionCommands() error = %v", err)
	}
	if len(commands) != 1 || commands[0].CommandRedacted != "whoami" {
		t.Fatalf("commands = %#v", commands)
	}
}

func TestServerForwardsPTYAndWindowChange(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	upstream := startExecUpstream(t)
	defer upstream.close()
	dir := t.TempDir()
	proxyHostKey, proxyHostKeyPath := testutil.WritePrivateKey(t, dir, "proxy_host")
	st, err := store.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("store.Open() error = %v", err)
	}
	defer st.Close()

	host, port := splitHostPort(t, upstream.addr)
	cfg := config.Defaults()
	cfg.Listen.HostKeyPath = proxyHostKeyPath
	cfg.Logs.Directory = dir
	cfg.Upstream.Host = host
	cfg.Upstream.Port = port
	cfg.Upstream.Username = "demo"
	cfg.Upstream.Password = "demo"
	cfg.Upstream.HostKeyFingerprint = ssh.FingerprintSHA256(upstream.hostKey.PublicKey())
	cfg.Users = []config.UserConfig{{Username: "alice", Password: "alice"}}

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

	client, err := ssh.Dial("tcp", listener.Addr().String(), &ssh.ClientConfig{
		User:            "alice",
		Auth:            []ssh.AuthMethod{ssh.Password("alice")},
		HostKeyCallback: ssh.FixedHostKey(proxyHostKey.PublicKey()),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatalf("ssh.Dial(proxy) error = %v", err)
	}
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		t.Fatalf("NewSession() error = %v", err)
	}
	if err := session.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err != nil {
		t.Fatalf("RequestPty() error = %v", err)
	}
	if err := session.Shell(); err != nil {
		t.Fatalf("Shell() error = %v", err)
	}
	if err := session.WindowChange(40, 120); err != nil {
		t.Fatalf("WindowChange() error = %v", err)
	}
	_ = session.Close()

	seen := collectEvents(t, upstream.events, 3)
	if !seen["pty-req"] {
		t.Fatalf("pty-req was not forwarded: %#v", seen)
	}
	if !seen["window-change"] {
		t.Fatalf("window-change was not forwarded: %#v", seen)
	}
}

func TestServerClosesClientWhenUpstreamDies(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	upstream := startClosingUpstream(t)
	defer upstream.close()
	dir := t.TempDir()
	proxyHostKey, proxyHostKeyPath := testutil.WritePrivateKey(t, dir, "proxy_host")
	st, err := store.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("store.Open() error = %v", err)
	}
	defer st.Close()

	host, port := splitHostPort(t, upstream.addr)
	cfg := config.Defaults()
	cfg.Listen.Address = "127.0.0.1:0"
	cfg.Listen.HostKeyPath = proxyHostKeyPath
	cfg.Logs.Directory = dir
	cfg.Database.Path = ":memory:"
	cfg.Upstream.Host = host
	cfg.Upstream.Port = port
	cfg.Upstream.Username = "demo"
	cfg.Upstream.Password = "demo"
	cfg.Upstream.HostKeyFingerprint = ssh.FingerprintSHA256(upstream.hostKey.PublicKey())
	cfg.Users = []config.UserConfig{{Username: "alice", Password: "alice"}}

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

	client, err := ssh.Dial("tcp", listener.Addr().String(), &ssh.ClientConfig{
		User:            "alice",
		Auth:            []ssh.AuthMethod{ssh.Password("alice")},
		HostKeyCallback: ssh.FixedHostKey(proxyHostKey.PublicKey()),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatalf("ssh.Dial(proxy) error = %v", err)
	}
	clientDone := make(chan error, 1)
	go func() {
		clientDone <- client.Wait()
	}()
	select {
	case <-clientDone:
	case <-time.After(5 * time.Second):
		t.Fatal("client was not closed after upstream died")
	}
	waitForStoredSession(t, ctx, st)
}

func TestServerFinalizesSessionWhenUpstreamUnreachable(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dir := t.TempDir()
	proxyHostKey, proxyHostKeyPath := testutil.WritePrivateKey(t, dir, "proxy_host")
	st, err := store.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("store.Open() error = %v", err)
	}
	defer st.Close()

	// Bind a port then close it so the address has nothing listening: the upstream
	// dial fails fast and the session must still be finalized in the store.
	deadListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen(dead upstream) error = %v", err)
	}
	deadHost, deadPort := splitHostPort(t, deadListener.Addr().String())
	deadListener.Close()

	cfg := config.Defaults()
	cfg.Listen.Address = "127.0.0.1:0"
	cfg.Listen.HostKeyPath = proxyHostKeyPath
	cfg.Logs.Directory = dir
	cfg.Database.Path = ":memory:"
	cfg.Upstream.Host = deadHost
	cfg.Upstream.Port = deadPort
	cfg.Upstream.Username = "demo"
	cfg.Upstream.Password = "demo"
	cfg.Upstream.HostKeyFingerprint = "SHA256:unused"
	cfg.Upstream.Timeout = "2s"
	cfg.Users = []config.UserConfig{{Username: "alice", Password: "alice"}}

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

	client, err := ssh.Dial("tcp", listener.Addr().String(), &ssh.ClientConfig{
		User:            "alice",
		Auth:            []ssh.AuthMethod{ssh.Password("alice")},
		HostKeyCallback: ssh.FixedHostKey(proxyHostKey.PublicKey()),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatalf("ssh.Dial(proxy) error = %v", err)
	}
	defer client.Close()

	session := waitForStoredSession(t, ctx, st)
	if !session.EndedAt.Valid {
		t.Fatalf("aborted session was not finalized: ended_at is null")
	}
}

func TestServeCancelStopsAcceptButFinalizesActiveSession(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	upstream := startExecUpstream(t)
	defer upstream.close()
	dir := t.TempDir()
	_, proxyHostKeyPath := testutil.WritePrivateKey(t, dir, "proxy_host")
	st, err := store.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("store.Open() error = %v", err)
	}
	defer st.Close()

	host, port := splitHostPort(t, upstream.addr)
	cfg := config.Defaults()
	cfg.Listen.Address = "127.0.0.1:0"
	cfg.Listen.HostKeyPath = proxyHostKeyPath
	cfg.Logs.Directory = dir
	cfg.Database.Path = ":memory:"
	cfg.Upstream.Host = host
	cfg.Upstream.Port = port
	cfg.Upstream.Username = "demo"
	cfg.Upstream.Password = "demo"
	cfg.Upstream.HostKeyFingerprint = ssh.FingerprintSHA256(upstream.hostKey.PublicKey())
	cfg.Users = []config.UserConfig{{Username: "alice", Password: "alice"}}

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

	client, err := ssh.Dial("tcp", listener.Addr().String(), &ssh.ClientConfig{
		User:            "alice",
		Auth:            []ssh.AuthMethod{ssh.Password("alice")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatalf("ssh.Dial(proxy) error = %v", err)
	}
	waitForStartedSession(t, context.Background(), st)
	cancel()
	client.Close()
	waitForStoredSession(t, context.Background(), st)

	select {
	case err := <-serveDone:
		if err != nil {
			t.Fatalf("Serve() error = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve() did not stop")
	}
}

func TestServeCancelStopsAfterStalledClientHandshake(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dir := t.TempDir()
	_, proxyHostKeyPath := testutil.WritePrivateKey(t, dir, "proxy_host")
	cfg := config.Defaults()
	cfg.Listen.HostKeyPath = proxyHostKeyPath
	cfg.Logs.Directory = dir
	cfg.Users = []config.UserConfig{{Username: "alice", Password: "alice"}}

	server, err := NewServer(cfg, nil, nil)
	if err != nil {
		t.Fatalf("NewServer() error = %v", err)
	}
	server.clientHandshakeTimeout = 100 * time.Millisecond
	base, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	listener := &acceptNotifyListener{
		Listener: base,
		accepted: make(chan struct{}, 1),
	}
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- server.Serve(ctx, listener)
	}()

	client, err := net.DialTimeout("tcp", listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("DialTimeout() error = %v", err)
	}
	defer client.Close()
	select {
	case <-listener.accepted:
	case <-time.After(time.Second):
		t.Fatal("server did not accept stalled client")
	}
	cancel()

	select {
	case err := <-serveDone:
		if err != nil {
			t.Fatalf("Serve() error = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve() did not stop after stalled handshake deadline")
	}
}

type execUpstream struct {
	hostKey ssh.Signer
	events  chan string
	close   func()
	addr    string
}

func startClosingUpstream(t testing.TB) execUpstream {
	t.Helper()
	hostKey := testutil.NewSigner(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	events := make(chan string, 16)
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
			go handleClosingUpstreamConn(t, conn, hostKey)
		}
	}()
	return execUpstream{
		addr:    listener.Addr().String(),
		hostKey: hostKey,
		events:  events,
		close: func() {
			cancel()
			listener.Close()
		},
	}
}

func startExecUpstream(t testing.TB) execUpstream {
	t.Helper()
	hostKey := testutil.NewSigner(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	events := make(chan string, 16)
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
			go handleExecUpstreamConn(t, conn, hostKey, events)
		}
	}()
	return execUpstream{
		addr:    listener.Addr().String(),
		hostKey: hostKey,
		events:  events,
		close: func() {
			cancel()
			listener.Close()
		},
	}
}

func handleExecUpstreamConn(t testing.TB, conn net.Conn, hostKey ssh.Signer, events chan<- string) {
	t.Helper()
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
		go handleExecRequests(channel, requests, events)
	}
}

func handleClosingUpstreamConn(t testing.TB, conn net.Conn, hostKey ssh.Signer) {
	t.Helper()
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
	go ssh.DiscardRequests(reqs)
	go discardChannels(chans)
	time.Sleep(50 * time.Millisecond)
	sshConn.Close()
}

func handleExecRequests(channel ssh.Channel, requests <-chan *ssh.Request, events chan<- string) {
	defer channel.Close()
	for req := range requests {
		switch req.Type {
		case "pty-req", "window-change", "shell":
			events <- req.Type
			if req.WantReply {
				req.Reply(true, nil)
			}
		case "exec":
			events <- req.Type
			var payload struct {
				Command string
			}
			ssh.Unmarshal(req.Payload, &payload)
			req.Reply(true, nil)
			io.WriteString(channel, "ran: "+payload.Command+"\n")
			channel.SendRequest("exit-status", false, ssh.Marshal(struct {
				Status uint32
			}{Status: 0}))
			return
		default:
			req.Reply(false, nil)
		}
	}
}

func waitForStoredSession(t *testing.T, ctx context.Context, st *store.Store) store.Session {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		sessions, err := st.ListSessionsByUsername(ctx, store.ListSessionsByUsernameParams{
			Username:  "alice",
			StartedAt: "2026-01-01T00:00:00Z",
			Limit:     10,
		})
		if err != nil && err != sql.ErrNoRows {
			t.Fatalf("ListSessionsByUsername() error = %v", err)
		}
		for _, session := range sessions {
			if session.EndedAt.Valid {
				return session
			}
		}
		select {
		case <-deadline:
			t.Fatal("session was not finalized")
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func waitForStartedSession(t *testing.T, ctx context.Context, st *store.Store) store.Session {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		sessions, err := st.ListSessionsByUsername(ctx, store.ListSessionsByUsernameParams{
			Username:  "alice",
			StartedAt: "2026-01-01T00:00:00Z",
			Limit:     10,
		})
		if err != nil && err != sql.ErrNoRows {
			t.Fatalf("ListSessionsByUsername() error = %v", err)
		}
		if len(sessions) > 0 {
			return sessions[0]
		}
		select {
		case <-deadline:
			t.Fatal("session was not created")
		case <-time.After(10 * time.Millisecond):
		}
	}
}

type acceptNotifyListener struct {
	net.Listener
	accepted chan struct{}
}

func (l *acceptNotifyListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err == nil {
		select {
		case l.accepted <- struct{}{}:
		default:
		}
	}
	return conn, err
}

func collectEvents(t *testing.T, events <-chan string, want int) map[string]bool {
	t.Helper()
	seen := map[string]bool{}
	deadline := time.After(5 * time.Second)
	for len(seen) < want {
		select {
		case event := <-events:
			seen[event] = true
		case <-deadline:
			return seen
		}
	}
	return seen
}

func splitHostPort(t testing.TB, addr string) (string, int) {
	t.Helper()
	host, portText, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("SplitHostPort() error = %v", err)
	}
	var port int
	if _, err := fmt.Sscanf(portText, "%d", &port); err != nil {
		t.Fatalf("Sscanf(port) error = %v", err)
	}
	return host, port
}
