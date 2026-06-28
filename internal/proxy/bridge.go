package proxy

import (
	"io"
	"log/slog"
	"sync"

	"golang.org/x/crypto/ssh"
)

type requestSender interface {
	SendRequest(name string, wantReply bool, payload []byte) (bool, []byte, error)
}

func bridgeGlobalRequests(dst requestSender, requests <-chan *ssh.Request, logger *slog.Logger) {
	for req := range requests {
		ok, payload, err := dst.SendRequest(req.Type, req.WantReply, req.Payload)
		if req.WantReply {
			if err != nil {
				req.Reply(false, nil)
			} else {
				req.Reply(ok, payload)
			}
		}
		if err != nil {
			logger.Debug("global request forwarding failed", "type", req.Type, "error", err)
		}
	}
}

func bridgeNewChannels(upstream *ssh.Client, channels <-chan ssh.NewChannel, stdinLog io.Writer, logger *slog.Logger) {
	for clientNewChannel := range channels {
		upstreamChannel, upstreamRequests, err := upstream.OpenChannel(clientNewChannel.ChannelType(), clientNewChannel.ExtraData())
		if err != nil {
			rejectChannel(clientNewChannel, err)
			continue
		}
		clientChannel, clientRequests, err := clientNewChannel.Accept()
		if err != nil {
			upstreamChannel.Close()
			logger.Debug("client channel accept failed", "type", clientNewChannel.ChannelType(), "error", err)
			continue
		}
		var logWriter io.Writer
		if clientNewChannel.ChannelType() == "session" {
			logWriter = stdinLog
		}
		go bridgeAcceptedChannel(clientChannel, clientRequests, upstreamChannel, upstreamRequests, logWriter, logger)
	}
}

func bridgeAcceptedChannel(client ssh.Channel, clientRequests <-chan *ssh.Request, upstream ssh.Channel, upstreamRequests <-chan *ssh.Request, stdinLog io.Writer, logger *slog.Logger) {
	var wg sync.WaitGroup
	wg.Add(6)
	go func() {
		defer wg.Done()
		forwardChannelRequests(upstream, clientRequests, logger)
	}()
	go func() {
		defer wg.Done()
		forwardChannelRequests(client, upstreamRequests, logger)
	}()
	go func() {
		defer wg.Done()
		copyAndCloseWrite(upstream, client, stdinLog)
	}()
	go func() {
		defer wg.Done()
		copyAndCloseWrite(client, upstream, nil)
	}()
	go func() {
		defer wg.Done()
		copyAndCloseWrite(upstream.Stderr(), client.Stderr(), nil)
	}()
	go func() {
		defer wg.Done()
		copyAndCloseWrite(client.Stderr(), upstream.Stderr(), nil)
	}()
	wg.Wait()
	client.Close()
	upstream.Close()
}

func forwardChannelRequests(dst ssh.Channel, requests <-chan *ssh.Request, logger *slog.Logger) {
	for req := range requests {
		ok, err := dst.SendRequest(req.Type, req.WantReply, req.Payload)
		if req.WantReply {
			if err != nil {
				req.Reply(false, nil)
			} else {
				req.Reply(ok, nil)
			}
		}
		if err != nil {
			logger.Debug("channel request forwarding failed", "type", req.Type, "error", err)
		}
	}
}

type closeWriter interface {
	CloseWrite() error
}

func copyAndCloseWrite(dst io.Writer, src io.Reader, tee io.Writer) {
	reader := src
	if tee != nil {
		reader = io.TeeReader(src, tee)
	}
	_, _ = io.Copy(dst, reader)
	if cw, ok := dst.(closeWriter); ok {
		_ = cw.CloseWrite()
	}
}

func rejectChannel(ch ssh.NewChannel, err error) {
	if openErr, ok := err.(*ssh.OpenChannelError); ok {
		ch.Reject(openErr.Reason, openErr.Message)
		return
	}
	ch.Reject(ssh.ConnectionFailed, err.Error())
}
