package proxy

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"charon/internal/config"
	"charon/internal/testutil"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func TestPinnedHostKeyCallbackAcceptsMatchingFingerprint(t *testing.T) {
	signer := testutil.NewSigner(t)
	cb, err := upstreamHostKeyCallback(config.UpstreamConfig{
		HostKeyFingerprint: ssh.FingerprintSHA256(signer.PublicKey()),
	})
	if err != nil {
		t.Fatalf("upstreamHostKeyCallback() error = %v", err)
	}

	if err := cb("upstream:22", &net.TCPAddr{}, signer.PublicKey()); err != nil {
		t.Fatalf("HostKeyCallback() error = %v", err)
	}
}

func TestPinnedHostKeyCallbackRejectsMismatch(t *testing.T) {
	cb, err := upstreamHostKeyCallback(config.UpstreamConfig{
		HostKeyFingerprint: ssh.FingerprintSHA256(testutil.NewSigner(t).PublicKey()),
	})
	if err != nil {
		t.Fatalf("upstreamHostKeyCallback() error = %v", err)
	}

	if err := cb("upstream:22", &net.TCPAddr{}, testutil.NewSigner(t).PublicKey()); err == nil {
		t.Fatal("HostKeyCallback() error = nil")
	}
}

func TestKnownHostsCallbackAcceptsMatchingHost(t *testing.T) {
	signer := testutil.NewSigner(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "known_hosts")
	line := knownhosts.Line([]string{"[upstream.test]:2222"}, signer.PublicKey())
	if err := os.WriteFile(path, []byte(line+"\n"), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	cb, err := upstreamHostKeyCallback(config.UpstreamConfig{KnownHostsPath: path})
	if err != nil {
		t.Fatalf("upstreamHostKeyCallback() error = %v", err)
	}
	if err := cb("upstream.test:2222", &net.TCPAddr{}, signer.PublicKey()); err != nil {
		t.Fatalf("HostKeyCallback() error = %v", err)
	}
}
