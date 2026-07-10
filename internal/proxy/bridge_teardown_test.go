package proxy

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"charon/internal/config"
	"charon/internal/testutil"

	"golang.org/x/crypto/ssh"
)

// teardownDeadline bounds how long a client may wait for the proxy to close a
// finished session channel. Real teardowns complete in microseconds in these
// in-process tests; the pre-fix hang only resolved when the whole upstream
// connection died, which never happens within this window.
const teardownDeadline = 2 * time.Second

// TestInteractiveClientSeesPromptChannelClose reproduces the reported hang: an
// interactive client (stdin held open, never EOFed) types exit, the upstream
// shell sends exit-status and closes its channel, and the client must observe
// the proxy's CHANNEL_CLOSE promptly.
//
// The observable is Session.Wait: x/crypto's session.wait ranges over the
// session's request channel, which the library closes only when CHANNEL_CLOSE
// arrives from the proxy, so Wait returning is exactly the event an OpenSSH
// client waits for before printing "Connection to localhost closed.". A hung
// teardown times out here, while closing the client channel before forwarding
// exit-status surfaces as a non-nil ExitMissingError, so this one assertion
// distinguishes both failure modes.
func TestInteractiveClientSeesPromptChannelClose(t *testing.T) {
	upstream := startScriptedUpstream(t, exitingShellUpstream)
	addr, hostKey := startTeardownProxy(t, upstream)
	client := dialTeardownProxy(t, addr, hostKey)
	runInteractiveExitSession(t, client)
}

func TestBridgeSessionTeardown(t *testing.T) {
	tests := []struct {
		name     string
		upstream func(s upstreamSession)
		run      func(t *testing.T, client *ssh.Client, upstream scriptedUpstream)
	}{
		{
			name:     "exec client EOFs stdin",
			upstream: execEchoUpstream,
			run: func(t *testing.T, client *ssh.Client, _ scriptedUpstream) {
				session, err := client.NewSession()
				if err != nil {
					t.Fatalf("NewSession() error = %v", err)
				}
				defer session.Close()
				session.Stdin = strings.NewReader("hello")
				var output bytes.Buffer
				session.Stdout = &output
				if err := session.Start("run"); err != nil {
					t.Fatalf("Start() error = %v", err)
				}
				if err := waitSessionWithin(t, session); err != nil {
					t.Fatalf("Wait() error = %v, want nil (exit-status 0)", err)
				}
				// The upstream echoes the command and everything it read from
				// stdin, so this also proves the client's stdin EOF was
				// forwarded: the upstream reads until EOF before replying.
				if got := output.String(); got != "run:hello\n" {
					t.Fatalf("output = %q, want %q", got, "run:hello\n")
				}
			},
		},
		{
			name:     "interactive upstream shell exits",
			upstream: exitingShellUpstream,
			run: func(t *testing.T, client *ssh.Client, _ scriptedUpstream) {
				runInteractiveExitSession(t, client)
			},
		},
		{
			name:     "upstream connection dies mid-session",
			upstream: dyingShellUpstream,
			run: func(t *testing.T, client *ssh.Client, _ scriptedUpstream) {
				session, stdin, stdout := startInteractiveSession(t, client)
				mustReadLine(t, stdout, "welcome\n")
				if _, err := io.WriteString(stdin, "die\n"); err != nil {
					t.Fatalf("write stdin error = %v", err)
				}
				if err := waitSessionWithin(t, session); err == nil {
					t.Fatal("Wait() = nil, want error: upstream died before sending exit-status")
				}
			},
		},
		{
			name:     "client closes channel first",
			upstream: lingeringShellUpstream,
			run: func(t *testing.T, client *ssh.Client, upstream scriptedUpstream) {
				session, _, stdout := startInteractiveSession(t, client)
				mustReadLine(t, stdout, "welcome\n")
				if err := session.Close(); err != nil {
					t.Fatalf("Close() error = %v", err)
				}
				// The lingering upstream never exits on its own, not even on
				// stdin EOF; only the proxy closing the upstream channel can
				// end it, so this observes the client's close being relayed.
				select {
				case event := <-upstream.events:
					if event != "upstream session closed" {
						t.Fatalf("event = %q, want %q", event, "upstream session closed")
					}
				case <-time.After(teardownDeadline):
					t.Fatal("upstream never observed the session close after the client closed its channel")
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			upstream := startScriptedUpstream(t, tt.upstream)
			addr, hostKey := startTeardownProxy(t, upstream)
			client := dialTeardownProxy(t, addr, hostKey)
			tt.run(t, client, upstream)
		})
	}
}

// runInteractiveExitSession drives the interactive flow shared by the
// reproducer and the table test: shell out, type exit while holding stdin
// open, and require exit-status plus a prompt channel close.
func runInteractiveExitSession(t *testing.T, client *ssh.Client) {
	t.Helper()
	session, stdin, stdout := startInteractiveSession(t, client)
	mustReadLine(t, stdout, "welcome\n")
	if _, err := io.WriteString(stdin, "exit\n"); err != nil {
		t.Fatalf("write stdin error = %v", err)
	}
	// stdin stays open across the wait, like a real terminal: the close below
	// must come from the proxy, not from the client giving up on stdin.
	if err := waitSessionWithin(t, session); err != nil {
		t.Fatalf("Wait() error = %v, want nil: exit-status 0 must arrive before the channel closes", err)
	}
	mustReadLine(t, stdout, "logout\n")
}

// startInteractiveSession opens a pty shell session whose stdin is a pipe the
// test holds open, mirroring a terminal user who never EOFs stdin.
func startInteractiveSession(t *testing.T, client *ssh.Client) (*ssh.Session, io.WriteCloser, *bufio.Reader) {
	t.Helper()
	session, err := client.NewSession()
	if err != nil {
		t.Fatalf("NewSession() error = %v", err)
	}
	t.Cleanup(func() { session.Close() })
	stdin, err := session.StdinPipe()
	if err != nil {
		t.Fatalf("StdinPipe() error = %v", err)
	}
	stdout, err := session.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe() error = %v", err)
	}
	if err := session.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err != nil {
		t.Fatalf("RequestPty() error = %v", err)
	}
	if err := session.Shell(); err != nil {
		t.Fatalf("Shell() error = %v", err)
	}
	return session, stdin, bufio.NewReader(stdout)
}

// waitSessionWithin returns Session.Wait's result, failing the test if the
// client does not observe the proxy's CHANNEL_CLOSE within teardownDeadline.
func waitSessionWithin(t *testing.T, session *ssh.Session) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- session.Wait() }()
	select {
	case err := <-done:
		return err
	case <-time.After(teardownDeadline):
		t.Fatal("session teardown hung: client never observed CHANNEL_CLOSE")
		return nil
	}
}

func mustReadLine(t *testing.T, reader *bufio.Reader, want string) {
	t.Helper()
	line, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("ReadString() error = %v, read %q", err, line)
	}
	if line != want {
		t.Fatalf("line = %q, want %q", line, want)
	}
}

// scriptedUpstream is an in-process SSH server whose per-session behavior is
// supplied by each test case.
type scriptedUpstream struct {
	addr    string
	hostKey ssh.Signer
	events  chan string
}

type upstreamSession struct {
	channel  ssh.Channel
	requests <-chan *ssh.Request
	// endConn severs the whole upstream SSH connection, simulating an
	// upstream that dies mid-session.
	endConn func()
	events  chan<- string
}

func startScriptedUpstream(t *testing.T, handle func(s upstreamSession)) scriptedUpstream {
	t.Helper()
	hostKey := testutil.NewSigner(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	t.Cleanup(func() { listener.Close() })
	events := make(chan string, 16)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go serveScriptedUpstreamConn(conn, hostKey, events, handle)
		}
	}()
	return scriptedUpstream{
		addr:    listener.Addr().String(),
		hostKey: hostKey,
		events:  events,
	}
}

func serveScriptedUpstreamConn(conn net.Conn, hostKey ssh.Signer, events chan<- string, handle func(s upstreamSession)) {
	serverConfig := &ssh.ServerConfig{
		PasswordCallback: func(meta ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if meta.User() == "demo" && string(pass) == "demo" {
				return nil, nil
			}
			return nil, fmt.Errorf("bad credentials")
		},
	}
	serverConfig.AddHostKey(hostKey)
	sshConn, channels, requests, err := ssh.NewServerConn(conn, serverConfig)
	if err != nil {
		conn.Close()
		return
	}
	defer sshConn.Close()
	go ssh.DiscardRequests(requests)
	for newChannel := range channels {
		if newChannel.ChannelType() != "session" {
			newChannel.Reject(ssh.UnknownChannelType, "session only")
			continue
		}
		channel, channelRequests, err := newChannel.Accept()
		if err != nil {
			return
		}
		go handle(upstreamSession{
			channel:  channel,
			requests: channelRequests,
			endConn:  func() { sshConn.Close() },
			events:   events,
		})
	}
}

// awaitShell replies to session requests until the shell request arrives, then
// keeps draining them in the background. The returned channel closes when the
// upstream-side session channel is fully closed.
func awaitShell(s upstreamSession) <-chan struct{} {
	closed := make(chan struct{})
	shellStarted := make(chan struct{})
	go func() {
		defer close(closed)
		started := false
		for req := range s.requests {
			ok := req.Type == "pty-req" || req.Type == "shell"
			if req.WantReply {
				req.Reply(ok, nil)
			}
			if req.Type == "shell" && !started {
				started = true
				close(shellStarted)
			}
		}
	}()
	select {
	case <-shellStarted:
	case <-closed:
	}
	return closed
}

// exitingShellUpstream mimics sshd running a shell that exits when the user
// types exit: banner, wait for the exit line, final output, then exit-status,
// EOF, and close, in the order OpenSSH sends them.
func exitingShellUpstream(s upstreamSession) {
	awaitShell(s)
	io.WriteString(s.channel, "welcome\n")
	reader := bufio.NewReader(s.channel)
	for {
		line, err := reader.ReadString('\n')
		if err != nil || line == "exit\n" {
			break
		}
	}
	io.WriteString(s.channel, "logout\n")
	sendExitStatus(s.channel, 0)
	s.channel.CloseWrite()
	s.channel.Close()
}

// execEchoUpstream handles one exec request: it reads the client's stdin to
// EOF, echoes command and stdin back, and ends the session like sshd does.
func execEchoUpstream(s upstreamSession) {
	var command string
	for req := range s.requests {
		if req.Type == "exec" {
			var payload struct {
				Command string
			}
			_ = ssh.Unmarshal(req.Payload, &payload)
			command = payload.Command
			req.Reply(true, nil)
			break
		}
		if req.WantReply {
			req.Reply(false, nil)
		}
	}
	go drainRequests(s.requests)
	stdin, _ := io.ReadAll(s.channel)
	fmt.Fprintf(s.channel, "%s:%s\n", command, stdin)
	sendExitStatus(s.channel, 0)
	s.channel.CloseWrite()
	s.channel.Close()
}

// dyingShellUpstream starts a shell, emits one line, then drops the whole
// upstream connection without any channel-level goodbye. It waits for the
// client's trigger line so the session is provably fully established (the
// client has read output) before the connection dies.
func dyingShellUpstream(s upstreamSession) {
	awaitShell(s)
	io.WriteString(s.channel, "welcome\n")
	reader := bufio.NewReader(s.channel)
	for {
		line, err := reader.ReadString('\n')
		if err != nil || line == "die\n" {
			break
		}
	}
	s.endConn()
}

// lingeringShellUpstream starts a shell that never exits on its own, not even
// on stdin EOF; only a CHANNEL_CLOSE from the proxy ends it, which it reports.
func lingeringShellUpstream(s upstreamSession) {
	closed := awaitShell(s)
	io.WriteString(s.channel, "welcome\n")
	<-closed
	s.events <- "upstream session closed"
}

func drainRequests(requests <-chan *ssh.Request) {
	for req := range requests {
		if req.WantReply {
			req.Reply(false, nil)
		}
	}
}

func sendExitStatus(channel ssh.Channel, status uint32) {
	_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct {
		Status uint32
	}{Status: status}))
}

// startTeardownProxy boots the full proxy server in front of the given
// upstream and returns its address and host key. No store is attached: these
// tests exercise the bridge, not persistence.
func startTeardownProxy(t *testing.T, upstream scriptedUpstream) (string, ssh.PublicKey) {
	t.Helper()
	dir := t.TempDir()
	proxyHostKey, proxyHostKeyPath := testutil.WritePrivateKey(t, dir, "proxy_host")
	host, port := splitHostPort(t, upstream.addr)
	cfg := config.Defaults()
	cfg.Listen.HostKeyPath = proxyHostKeyPath
	cfg.Logs.Directory = dir
	cfg.Upstream.Host = host
	cfg.Upstream.Port = port
	cfg.Upstream.Username = "demo"
	cfg.Upstream.Password = "demo"
	cfg.Upstream.HostKeyFingerprint = ssh.FingerprintSHA256(upstream.hostKey.PublicKey())
	cfg.Users = []config.UserConfig{{Username: "alice", PasswordHash: testutil.PasswordHash(t, "alice")}}

	server, err := NewServer(cfg, nil, nil)
	if err != nil {
		t.Fatalf("NewServer() error = %v", err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- server.Serve(ctx, listener)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-serveDone:
			if err != nil {
				t.Errorf("Serve() error = %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("Serve() did not stop")
		}
	})
	return listener.Addr().String(), proxyHostKey.PublicKey()
}

func dialTeardownProxy(t *testing.T, addr string, hostKey ssh.PublicKey) *ssh.Client {
	t.Helper()
	client, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User:            "alice",
		Auth:            []ssh.AuthMethod{ssh.Password("alice")},
		HostKeyCallback: ssh.FixedHostKey(hostKey),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatalf("ssh.Dial(proxy) error = %v", err)
	}
	t.Cleanup(func() { client.Close() })
	return client
}
