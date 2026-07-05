package proxy

import (
	"errors"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"

	"charon/internal/config"

	"golang.org/x/crypto/ssh"
)

type requestSender interface {
	SendRequest(name string, wantReply bool, payload []byte) (bool, []byte, error)
}

type channelOpener interface {
	OpenChannel(name string, data []byte) (ssh.Channel, <-chan *ssh.Request, error)
}

type channelDirection int

const (
	downstreamToUpstream channelDirection = iota
	upstreamToDownstream

	// golang.org/x/crypto/ssh caps a single channel packet at channelMaxPacket =
	// 1 << 15 (32 KiB). A channel Read can still coalesce several buffered packets
	// up to the 2 MiB window into one call, so a larger buffer would occasionally
	// copy more per iteration; we size to one packet to keep per-connection memory
	// low (two pooled buffers per channel) and accept the extra copy iterations on
	// bulk transfers, which are not the proxy's bottleneck.
	copyBufferSize = 32 * 1024
)

var copyBufferPool = sync.Pool{
	New: func() any {
		return new(make([]byte, copyBufferSize))
	},
}

func bridgeGlobalRequests(dst requestSender, requests <-chan *ssh.Request, forwarding config.ForwardingConfig, logger *slog.Logger) {
	for req := range requests {
		if !globalRequestAllowed(req.Type, forwarding) {
			if req.WantReply {
				req.Reply(false, nil)
			}
			continue
		}
		ok, payload, err := dst.SendRequest(req.Type, req.WantReply, req.Payload)
		if req.WantReply {
			if err != nil {
				req.Reply(false, nil)
			} else {
				req.Reply(ok, payload)
			}
		}
		if err != nil {
			logger.Debug("global request forwarding failed", "type", req.Type, "err", err)
		}
	}
}

func bridgeNewChannels(dst channelOpener, channels <-chan ssh.NewChannel, direction channelDirection, stdinLog io.Writer, forwarding config.ForwardingConfig, logger *slog.Logger) {
	for clientNewChannel := range channels {
		if !channelAllowed(clientNewChannel.ChannelType(), direction, forwarding) {
			clientNewChannel.Reject(ssh.Prohibited, "channel type disabled by proxy policy")
			continue
		}
		upstreamChannel, upstreamRequests, err := dst.OpenChannel(clientNewChannel.ChannelType(), clientNewChannel.ExtraData())
		if err != nil {
			rejectChannel(clientNewChannel, err)
			continue
		}
		clientChannel, clientRequests, err := clientNewChannel.Accept()
		if err != nil {
			upstreamChannel.Close()
			logger.Debug("client channel accept failed", "type", clientNewChannel.ChannelType(), "err", err)
			continue
		}
		var logWriter *sessionInputLog
		if clientNewChannel.ChannelType() == "session" && stdinLog != nil {
			logWriter = newSessionInputLog(stdinLog)
		}
		go bridgeAcceptedChannel(clientChannel, clientRequests, upstreamChannel, upstreamRequests, logWriter, forwarding, logger)
	}
}

func bridgeAcceptedChannel(client ssh.Channel, clientRequests <-chan *ssh.Request, upstream ssh.Channel, upstreamRequests <-chan *ssh.Request, stdinLog *sessionInputLog, forwarding config.ForwardingConfig, logger *slog.Logger) {
	upstreamRequestsDone := make(chan struct{})
	// relayMu orders the final client close after any client request already
	// being relayed: without it the teardown below could send CHANNEL_CLOSE to
	// the client between its request (say, exec) reaching the upstream and the
	// reply making it back, killing the reply for a call that actually ran.
	var relayMu sync.Mutex
	// Do not merge these request forwarders: SendRequest with WantReply=true
	// blocks until the peer replies, so one goroutine serving both directions can
	// deadlock when both sides have in-flight WantReply requests, such as agent
	// forwarding or X11 handshakes.
	go func() {
		for req := range clientRequests {
			relayMu.Lock()
			forwardChannelRequest(upstream, req, forwarding, stdinLog, logger)
			relayMu.Unlock()
		}
		// clientRequests closes only once the client's channel is fully closed
		// or its connection died, so nothing more can reach the upstream; close
		// it too, both to end a session the client abandoned and to unblock the
		// upstream-side copies below when the upstream never EOFs on its own.
		upstream.Close()
	}()
	go func() {
		defer close(upstreamRequestsDone)
		forwardChannelRequests(client, upstreamRequests, forwarding, nil, logger)
	}()
	// The client->upstream copy takes no part in the teardown ordering: an
	// interactive client never EOFs its stdin and hangs up only after it sees
	// our CHANNEL_CLOSE, so gating the close on this copy would stall teardown
	// until the whole connection died. It exits once either channel closes.
	go copyAndCloseWrite(upstream, client, stdinLog)
	stderrDone := make(chan struct{})
	go func() {
		defer close(stderrDone)
		copyAndCloseWrite(client.Stderr(), upstream.Stderr(), nil)
	}()
	copyAndCloseWrite(client, upstream, nil)
	<-stderrDone
	// Both upstream->client streams hit EOF, so the upstream finished, died, or
	// was closed above. upstreamRequests closes on the upstream's CHANNEL_CLOSE
	// (or connection teardown) and its forwarder drains it in order, so once it
	// is done any exit-status is already on the wire and closing the client
	// cannot lose it.
	<-upstreamRequestsDone
	relayMu.Lock()
	client.Close()
	relayMu.Unlock()
}

func forwardChannelRequests(dst ssh.Channel, requests <-chan *ssh.Request, forwarding config.ForwardingConfig, requestLog *sessionInputLog, logger *slog.Logger) {
	for req := range requests {
		forwardChannelRequest(dst, req, forwarding, requestLog, logger)
	}
}

func forwardChannelRequest(dst ssh.Channel, req *ssh.Request, forwarding config.ForwardingConfig, requestLog *sessionInputLog, logger *slog.Logger) {
	if !requestAllowed(req.Type, forwarding) {
		if req.WantReply {
			req.Reply(false, nil)
		}
		return
	}
	if requestLog != nil && req.Type == "subsystem" {
		requestLog.Disable()
	}
	if requestLog != nil && req.Type == "exec" {
		logExecRequest(requestLog, req.Payload)
	}
	ok, err := dst.SendRequest(req.Type, req.WantReply, req.Payload)
	if req.WantReply {
		if err != nil {
			req.Reply(false, nil)
		} else {
			req.Reply(ok, nil)
		}
	}
	if err != nil {
		logger.Debug("channel request forwarding failed", "type", req.Type, "err", err)
	}
}

func logExecRequest(w io.Writer, payload []byte) {
	var exec struct {
		Command string
	}
	if err := ssh.Unmarshal(payload, &exec); err != nil || exec.Command == "" {
		return
	}
	_, _ = io.WriteString(w, exec.Command+"\n")
}

type closeWriter interface {
	CloseWrite() error
}

func copyAndCloseWrite(dst io.Writer, src io.Reader, tee io.Writer) {
	reader := src
	if tee != nil {
		reader = io.TeeReader(src, tee)
	}
	bufp := copyBufferPool.Get().(*[]byte)
	defer copyBufferPool.Put(bufp)
	_, _ = io.CopyBuffer(dst, reader, *bufp)
	if cw, ok := dst.(closeWriter); ok {
		_ = cw.CloseWrite()
	}
}

type sessionInputLog struct {
	w       io.Writer
	enabled atomic.Bool
}

func newSessionInputLog(w io.Writer) *sessionInputLog {
	log := &sessionInputLog{w: w}
	log.enabled.Store(true)
	return log
}

func (l *sessionInputLog) Write(p []byte) (int, error) {
	if l == nil || l.w == nil || !l.enabled.Load() {
		return len(p), nil
	}
	_, _ = l.w.Write(p)
	return len(p), nil
}

func (l *sessionInputLog) Disable() {
	l.enabled.Store(false)
}

func rejectChannel(ch ssh.NewChannel, err error) {
	if openErr, ok := errors.AsType[*ssh.OpenChannelError](err); ok {
		ch.Reject(openErr.Reason, openErr.Message)
		return
	}
	ch.Reject(ssh.ConnectionFailed, err.Error())
}

func channelAllowed(channelType string, direction channelDirection, forwarding config.ForwardingConfig) bool {
	if direction == downstreamToUpstream {
		switch channelType {
		case "session":
			return true
		case "direct-tcpip":
			return forwarding.TCP
		default:
			return false
		}
	}
	switch channelType {
	case "forwarded-tcpip":
		return forwarding.TCP
	case "auth-agent@openssh.com":
		return forwarding.Agent
	case "x11":
		return forwarding.X11
	default:
		return false
	}
}

func requestAllowed(requestType string, forwarding config.ForwardingConfig) bool {
	switch requestType {
	case "auth-agent-req@openssh.com":
		return forwarding.Agent
	case "x11-req":
		return forwarding.X11
	default:
		return true
	}
}

func globalRequestAllowed(requestType string, forwarding config.ForwardingConfig) bool {
	switch requestType {
	case "tcpip-forward", "cancel-tcpip-forward":
		return forwarding.TCP
	case "streamlocal-forward@openssh.com", "cancel-streamlocal-forward@openssh.com":
		return false
	default:
		return true
	}
}
