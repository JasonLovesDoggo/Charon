package proxy

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"

	"charon/internal/config"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/ssh"
)

type Authenticator struct {
	users map[string]proxyUser
}

type ConnectionAuthenticator struct {
	auth         *Authenticator
	failedPubkey bool
	mu           sync.Mutex
}

type proxyUser struct {
	username string
	password string
	hash     []byte
	keys     map[string]ssh.PublicKey
}

func NewAuthenticator(users []config.UserConfig) (*Authenticator, error) {
	auth := &Authenticator{
		users: make(map[string]proxyUser, len(users)),
	}
	for _, cfg := range users {
		if _, exists := auth.users[cfg.Username]; exists {
			return nil, fmt.Errorf("duplicate proxy user %q", cfg.Username)
		}
		user := proxyUser{
			username: cfg.Username,
			password: cfg.Password,
			hash:     []byte(cfg.PasswordHash),
			keys:     map[string]ssh.PublicKey{},
		}
		for _, raw := range cfg.AuthorizedKeys {
			key, err := parseAuthorizedKey(raw)
			if err != nil {
				return nil, fmt.Errorf("user %q authorized key: %w", cfg.Username, err)
			}
			user.keys[string(key.Marshal())] = key
		}
		for _, path := range cfg.AuthorizedKeyFiles {
			keys, err := loadAuthorizedKeyFile(path)
			if err != nil {
				return nil, fmt.Errorf("user %q authorized key file %q: %w", cfg.Username, path, err)
			}
			for _, key := range keys {
				user.keys[string(key.Marshal())] = key
			}
		}
		auth.users[cfg.Username] = user
	}
	return auth, nil
}

func (a *Authenticator) ForConnection() *ConnectionAuthenticator {
	return &ConnectionAuthenticator{auth: a}
}

func (a *Authenticator) PublicKeyCallback(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
	user, ok := a.users[meta.User()]
	if !ok {
		return nil, errors.New("unknown user")
	}
	if _, ok := user.keys[string(key.Marshal())]; !ok {
		return nil, errors.New("public key not authorized")
	}
	return &ssh.Permissions{Extensions: map[string]string{
		"auth_method":            "publickey",
		"username":               meta.User(),
		"public_key_fingerprint": ssh.FingerprintSHA256(key),
	}}, nil
}

func (c *ConnectionAuthenticator) PublicKeyCallback(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
	return c.auth.PublicKeyCallback(meta, key)
}

func (c *ConnectionAuthenticator) PasswordCallback(meta ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
	user, ok := c.auth.users[meta.User()]
	if !ok {
		return nil, errors.New("unknown user")
	}
	if len(user.keys) > 0 && c.hasFailedPubkey() {
		return nil, errors.New("password fallback denied after rejected public key")
	}
	if !user.passwordOK(pass) {
		return nil, errors.New("password rejected")
	}
	return &ssh.Permissions{Extensions: map[string]string{
		"auth_method": "password",
		"username":    meta.User(),
	}}, nil
}

func (c *ConnectionAuthenticator) AuthLogCallback(meta ssh.ConnMetadata, method string, err error) {
	if method != "publickey" || err == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.failedPubkey = true
}

func (c *ConnectionAuthenticator) hasFailedPubkey() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.failedPubkey
}

func (u proxyUser) passwordOK(pass []byte) bool {
	if u.password != "" && subtle.ConstantTimeCompare([]byte(u.password), pass) == 1 {
		return true
	}
	return len(u.hash) > 0 && bcrypt.CompareHashAndPassword(u.hash, pass) == nil
}

func parseAuthorizedKey(raw string) (ssh.PublicKey, error) {
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(raw)))
	if err != nil {
		return nil, err
	}
	return key, nil
}

func loadAuthorizedKeyFile(path string) ([]ssh.PublicKey, error) {
	body, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var keys []ssh.PublicKey
	for len(body) > 0 {
		key, _, _, rest, err := ssh.ParseAuthorizedKey(body)
		if err != nil {
			return nil, err
		}
		keys = append(keys, key)
		body = rest
	}
	return keys, nil
}
