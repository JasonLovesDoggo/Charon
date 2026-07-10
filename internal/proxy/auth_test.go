package proxy

import (
	"net"
	"testing"
	"time"

	"charon/internal/config"
	"charon/internal/testutil"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/ssh"
)

func TestAuthenticatorAcceptsPublicKey(t *testing.T) {
	signer := testutil.NewSigner(t)
	auth := newTestAuthenticator(t, []config.UserConfig{{
		Username:       "alice",
		AuthorizedKeys: []string{string(ssh.MarshalAuthorizedKey(signer.PublicKey()))},
	}})

	runAuthClient(t, auth, "alice", ssh.PublicKeys(signer))
}

func TestAuthenticatorAcceptsPasswordHash(t *testing.T) {
	auth := newTestAuthenticator(t, []config.UserConfig{{
		Username:     "alice",
		PasswordHash: testutil.PasswordHash(t, "secret"),
	}})

	runAuthClient(t, auth, "alice", ssh.Password("secret"))
}

// A user that has an authorized key but presents the wrong one must still be
// able to fall back to a valid password. This mirrors real SSH clients, which
// probe every agent key (each a failed public-key attempt) before offering a
// password. Blocking the fallback here would lock out legitimate users without
// stopping any attacker, who would simply skip the key step entirely.
func TestAuthenticatorPasswordFallbackAfterRejectedPublicKey(t *testing.T) {
	rightSigner := testutil.NewSigner(t)
	wrongSigner := testutil.NewSigner(t)
	auth := newTestAuthenticator(t, []config.UserConfig{{
		Username:       "alice",
		PasswordHash:   testutil.PasswordHash(t, "secret"),
		AuthorizedKeys: []string{string(ssh.MarshalAuthorizedKey(rightSigner.PublicKey()))},
	}})

	runAuthClient(t, auth, "alice", ssh.PublicKeys(wrongSigner), ssh.Password("secret"))
}

func TestAuthenticatorDeniesWrongPassword(t *testing.T) {
	auth := newTestAuthenticator(t, []config.UserConfig{{
		Username:     "alice",
		PasswordHash: testutil.PasswordHash(t, "secret"),
	}})

	err := runAuthClientErr(t, auth, "alice", ssh.Password("wrong"))
	if err == nil {
		t.Fatal("runAuthClientErr() error = nil, want auth failure")
	}
}

func TestAuthenticatorDeniesPasswordForKeyOnlyUser(t *testing.T) {
	signer := testutil.NewSigner(t)
	auth := newTestAuthenticator(t, []config.UserConfig{{
		Username:       "alice",
		AuthorizedKeys: []string{string(ssh.MarshalAuthorizedKey(signer.PublicKey()))},
	}})

	err := runAuthClientErr(t, auth, "alice", ssh.Password("charon-nonexistent-user-timing-guard"))
	if err == nil {
		t.Fatal("runAuthClientErr() error = nil, want auth failure")
	}
}

// An unknown username is still rejected. The timing-guard bcrypt against the
// dummy hash runs first (so response time does not leak user existence), but it
// must never grant access.
func TestAuthenticatorDeniesUnknownUser(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("secret"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("GenerateFromPassword() error = %v", err)
	}
	auth := newTestAuthenticator(t, []config.UserConfig{{
		Username:     "alice",
		PasswordHash: string(hash),
	}})

	if err := runAuthClientErr(t, auth, "mallory", ssh.Password("secret")); err == nil {
		t.Fatal("runAuthClientErr() error = nil, want unknown-user rejection")
	}
}

func newTestAuthenticator(t *testing.T, users []config.UserConfig) *Authenticator {
	t.Helper()
	auth, err := NewAuthenticator(users)
	if err != nil {
		t.Fatalf("NewAuthenticator() error = %v", err)
	}
	return auth
}

func runAuthClient(t *testing.T, auth *Authenticator, username string, methods ...ssh.AuthMethod) {
	t.Helper()
	if err := runAuthClientErr(t, auth, username, methods...); err != nil {
		t.Fatalf("runAuthClientErr() error = %v", err)
	}
}

func runAuthClientErr(t *testing.T, auth *Authenticator, username string, methods ...ssh.AuthMethod) error {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	defer listener.Close()

	hostSigner := testutil.NewSigner(t)
	serverDone := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverDone <- err
			return
		}
		defer conn.Close()

		serverConfig := &ssh.ServerConfig{
			PublicKeyCallback: auth.PublicKeyCallback,
			PasswordCallback:  auth.PasswordCallback,
		}
		serverConfig.AddHostKey(hostSigner)
		sshConn, chans, reqs, err := ssh.NewServerConn(conn, serverConfig)
		if err != nil {
			serverDone <- err
			return
		}
		go ssh.DiscardRequests(reqs)
		go discardChannels(chans)
		sshConn.Close()
		serverDone <- nil
	}()

	clientConfig := &ssh.ClientConfig{
		User:            username,
		Auth:            methods,
		HostKeyCallback: ssh.FixedHostKey(hostSigner.PublicKey()),
		Timeout:         5 * time.Second,
	}
	client, err := ssh.Dial("tcp", listener.Addr().String(), clientConfig)
	if err == nil {
		client.Close()
	}

	select {
	case <-serverDone:
	case <-time.After(5 * time.Second):
		t.Fatal("server did not finish")
	}
	return err
}

func discardChannels(chans <-chan ssh.NewChannel) {
	for ch := range chans {
		ch.Reject(ssh.Prohibited, "no channels in auth test")
	}
}
