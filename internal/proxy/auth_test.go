package proxy

import (
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"testing"
	"time"

	"charon/internal/config"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/ssh"
)

func TestAuthenticatorAcceptsPublicKey(t *testing.T) {
	signer := newSigner(t)
	auth := newTestAuthenticator(t, []config.UserConfig{{
		Username:       "alice",
		AuthorizedKeys: []string{string(ssh.MarshalAuthorizedKey(signer.PublicKey()))},
	}})

	runAuthClient(t, auth, "alice", ssh.PublicKeys(signer))
}

func TestAuthenticatorAcceptsPassword(t *testing.T) {
	auth := newTestAuthenticator(t, []config.UserConfig{{
		Username: "alice",
		Password: "secret",
	}})

	runAuthClient(t, auth, "alice", ssh.Password("secret"))
}

func TestAuthenticatorAcceptsBcryptPassword(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("secret"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("GenerateFromPassword() error = %v", err)
	}
	auth := newTestAuthenticator(t, []config.UserConfig{{
		Username:     "alice",
		PasswordHash: string(hash),
	}})

	runAuthClient(t, auth, "alice", ssh.Password("secret"))
}

func TestAuthenticatorDeniesPasswordAfterRejectedPublicKey(t *testing.T) {
	rightSigner := newSigner(t)
	wrongSigner := newSigner(t)
	auth := newTestAuthenticator(t, []config.UserConfig{{
		Username:       "alice",
		Password:       "secret",
		AuthorizedKeys: []string{string(ssh.MarshalAuthorizedKey(rightSigner.PublicKey()))},
	}})

	err := runAuthClientErr(t, auth, "alice", ssh.PublicKeys(wrongSigner), ssh.Password("secret"))
	if err == nil {
		t.Fatal("runAuthClientErr() error = nil")
	}
}

func TestAuthenticatorFailedPublicKeyIsPerConnection(t *testing.T) {
	rightSigner := newSigner(t)
	wrongSigner := newSigner(t)
	auth := newTestAuthenticator(t, []config.UserConfig{{
		Username:       "alice",
		Password:       "secret",
		AuthorizedKeys: []string{string(ssh.MarshalAuthorizedKey(rightSigner.PublicKey()))},
	}})

	err := runAuthClientErr(t, auth, "alice", ssh.PublicKeys(wrongSigner), ssh.Password("secret"))
	if err == nil {
		t.Fatal("first runAuthClientErr() error = nil")
	}
	runAuthClient(t, auth, "alice", ssh.Password("secret"))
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

	hostSigner := newSigner(t)
	serverDone := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverDone <- err
			return
		}
		defer conn.Close()

		connAuth := auth.ForConnection()
		serverConfig := &ssh.ServerConfig{
			PublicKeyCallback: connAuth.PublicKeyCallback,
			PasswordCallback:  connAuth.PasswordCallback,
			AuthLogCallback:   connAuth.AuthLogCallback,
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
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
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

func newSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("NewSignerFromKey() error = %v", err)
	}
	return signer
}
