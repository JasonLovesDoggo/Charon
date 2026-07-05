package proxy

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"os"
	"strings"

	"charon/internal/config"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/ssh"
)

type Authenticator struct {
	users     map[string]proxyUser
	dummyHash []byte
}

type proxyUser struct {
	keys     map[string]ssh.PublicKey
	username string
	password string
	hash     []byte
}

func NewAuthenticator(users []config.UserConfig) (*Authenticator, error) {
	// A precomputed hash of an unguessable password. Password attempts for
	// unknown users (or users with no configured hash) are compared against it so
	// bcrypt runs on every attempt, keeping response time independent of whether
	// the username exists. That closes the timing oracle for username enumeration;
	// random jitter would not, since an attacker averages zero-mean noise away.
	dummyHash, err := bcrypt.GenerateFromPassword([]byte("charon-nonexistent-user-timing-guard"), bcrypt.DefaultCost)
	if err != nil {
		return nil, fmt.Errorf("generate timing-guard hash: %w", err)
	}
	auth := &Authenticator{
		users:     make(map[string]proxyUser, len(users)),
		dummyHash: dummyHash,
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

// PasswordCallback authenticates a user by password. Per the spec, public keys
// are the default and password is a fallback, so a rejected or unoffered key
// never blocks a valid password: SSH clients probe every agent key before
// trying a password, and gating on those probe failures would lock out
// legitimate users while stopping no attacker (an attacker simply skips the key
// step and goes straight to the password).
func (a *Authenticator) PasswordCallback(meta ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
	user, ok := a.users[meta.User()]

	// Always run exactly one bcrypt comparison, against the user's hash when it
	// exists and the dummy hash otherwise, so the response time never reveals
	// whether the username is valid. The bcrypt result only counts for a real
	// user that actually configured a hash.
	refHash := a.dummyHash
	if ok && len(user.hash) > 0 {
		refHash = user.hash
	}
	bcryptOK := bcrypt.CompareHashAndPassword(refHash, pass) == nil

	if !ok {
		return nil, errors.New("unknown user")
	}
	plaintextOK := user.password != "" && subtle.ConstantTimeCompare([]byte(user.password), pass) == 1
	if !plaintextOK && !(len(user.hash) > 0 && bcryptOK) {
		return nil, errors.New("password rejected")
	}
	return &ssh.Permissions{Extensions: map[string]string{
		"auth_method": "password",
		"username":    meta.User(),
	}}, nil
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
