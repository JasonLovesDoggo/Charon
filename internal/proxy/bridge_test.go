package proxy

import (
	"testing"

	"charon/internal/config"
)

func TestChannelAllowedDefaultsToSessionOnly(t *testing.T) {
	for _, channelType := range []string{"session"} {
		if !channelAllowed(channelType, config.ForwardingConfig{}) {
			t.Fatalf("%s should be allowed", channelType)
		}
	}
	for _, channelType := range []string{"direct-tcpip", "forwarded-tcpip", "auth-agent@openssh.com", "x11", "weird"} {
		if channelAllowed(channelType, config.ForwardingConfig{}) {
			t.Fatalf("%s should be denied", channelType)
		}
	}
}

func TestChannelAllowedHonorsForwardingConfig(t *testing.T) {
	cfg := config.ForwardingConfig{TCP: true, Agent: true, X11: true}
	for _, channelType := range []string{"direct-tcpip", "forwarded-tcpip", "auth-agent@openssh.com", "x11"} {
		if !channelAllowed(channelType, cfg) {
			t.Fatalf("%s should be allowed", channelType)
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
