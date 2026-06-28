package proxy

import (
	"bytes"
	"testing"

	"charon/internal/config"

	"golang.org/x/crypto/ssh"
)

func TestChannelAllowedDefaultsToSessionOnly(t *testing.T) {
	for _, channelType := range []string{"session"} {
		if !channelAllowed(channelType, downstreamToUpstream, config.ForwardingConfig{}) {
			t.Fatalf("%s should be allowed", channelType)
		}
	}
	for _, channelType := range []string{"direct-tcpip", "forwarded-tcpip", "auth-agent@openssh.com", "x11", "weird"} {
		if channelAllowed(channelType, downstreamToUpstream, config.ForwardingConfig{}) {
			t.Fatalf("%s should be denied", channelType)
		}
	}
}

func TestChannelAllowedHonorsForwardingConfigByDirection(t *testing.T) {
	cfg := config.ForwardingConfig{TCP: true, Agent: true, X11: true}
	if !channelAllowed("direct-tcpip", downstreamToUpstream, cfg) {
		t.Fatal("direct-tcpip should be allowed downstream to upstream")
	}
	for _, channelType := range []string{"forwarded-tcpip", "auth-agent@openssh.com", "x11"} {
		if channelAllowed(channelType, downstreamToUpstream, cfg) {
			t.Fatalf("%s should be denied downstream to upstream", channelType)
		}
	}
	if channelAllowed("direct-tcpip", upstreamToDownstream, cfg) {
		t.Fatal("direct-tcpip should be denied upstream to downstream")
	}
	for _, channelType := range []string{"forwarded-tcpip", "auth-agent@openssh.com", "x11"} {
		if !channelAllowed(channelType, upstreamToDownstream, cfg) {
			t.Fatalf("%s should be allowed upstream to downstream", channelType)
		}
	}
}

func TestRequestAllowedHonorsAgentAndX11Config(t *testing.T) {
	if requestAllowed("auth-agent-req@openssh.com", config.ForwardingConfig{}) {
		t.Fatal("agent request should be denied")
	}
	if requestAllowed("x11-req", config.ForwardingConfig{}) {
		t.Fatal("x11 request should be denied")
	}
	cfg := config.ForwardingConfig{Agent: true, X11: true}
	if !requestAllowed("auth-agent-req@openssh.com", cfg) {
		t.Fatal("agent request should be allowed")
	}
	if !requestAllowed("x11-req", cfg) {
		t.Fatal("x11 request should be allowed")
	}
}

func TestGlobalRequestAllowedHonorsTCPConfig(t *testing.T) {
	if globalRequestAllowed("tcpip-forward", config.ForwardingConfig{}) {
		t.Fatal("tcpip-forward should be denied")
	}
	if globalRequestAllowed("cancel-tcpip-forward", config.ForwardingConfig{}) {
		t.Fatal("cancel-tcpip-forward should be denied")
	}
	if !globalRequestAllowed("tcpip-forward", config.ForwardingConfig{TCP: true}) {
		t.Fatal("tcpip-forward should be allowed")
	}
	if !globalRequestAllowed("keepalive@openssh.com", config.ForwardingConfig{}) {
		t.Fatal("unrelated global request should pass")
	}
	if globalRequestAllowed("streamlocal-forward@openssh.com", config.ForwardingConfig{TCP: true}) {
		t.Fatal("streamlocal-forward should be denied")
	}
	if globalRequestAllowed("cancel-streamlocal-forward@openssh.com", config.ForwardingConfig{TCP: true}) {
		t.Fatal("cancel-streamlocal-forward should be denied")
	}
}

func TestLogExecRequestWritesCommandLine(t *testing.T) {
	var buf bytes.Buffer
	payload := ssh.Marshal(struct {
		Command string
	}{Command: "whoami"})
	logExecRequest(&buf, payload)
	if got := buf.String(); got != "whoami\n" {
		t.Fatalf("logged command = %q", got)
	}
}
