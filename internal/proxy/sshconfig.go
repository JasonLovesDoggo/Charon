package proxy

import (
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"charon/internal/config"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func LoadHostSigner(path string) (ssh.Signer, error) {
	key, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	signer, err := ssh.ParsePrivateKey(key)
	if err != nil {
		return nil, err
	}
	return signer, nil
}

func UpstreamClientConfig(cfg config.UpstreamConfig, timeout time.Duration) (*ssh.ClientConfig, error) {
	auth, err := upstreamAuthMethods(cfg)
	if err != nil {
		return nil, err
	}
	hostKeyCallback, err := upstreamHostKeyCallback(cfg)
	if err != nil {
		return nil, err
	}
	return &ssh.ClientConfig{
		User:            cfg.Username,
		Auth:            auth,
		HostKeyCallback: hostKeyCallback,
		Timeout:         timeout,
	}, nil
}

func upstreamAuthMethods(cfg config.UpstreamConfig) ([]ssh.AuthMethod, error) {
	var methods []ssh.AuthMethod
	if cfg.PrivateKeyPath != "" {
		key, err := os.ReadFile(cfg.PrivateKeyPath)
		if err != nil {
			return nil, err
		}
		var signer ssh.Signer
		if cfg.PrivateKeyPass != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase(key, []byte(cfg.PrivateKeyPass))
		} else {
			signer, err = ssh.ParsePrivateKey(key)
		}
		if err != nil {
			return nil, err
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}
	if cfg.Password != "" {
		methods = append(methods, ssh.Password(cfg.Password))
	}
	if len(methods) == 0 {
		return nil, errors.New("no upstream auth methods configured")
	}
	return methods, nil
}

func upstreamHostKeyCallback(cfg config.UpstreamConfig) (ssh.HostKeyCallback, error) {
	var callbacks []ssh.HostKeyCallback
	if cfg.KnownHostsPath != "" {
		cb, err := knownhosts.New(cfg.KnownHostsPath)
		if err != nil {
			return nil, err
		}
		callbacks = append(callbacks, cb)
	}
	if cfg.HostKeyFingerprint != "" {
		want := cfg.HostKeyFingerprint
		callbacks = append(callbacks, func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			got := ssh.FingerprintSHA256(key)
			if got != want {
				return fmt.Errorf("upstream host key mismatch for %s: got %s", hostname, got)
			}
			return nil
		})
	}
	if len(callbacks) == 0 {
		return nil, errors.New("known_hosts or host key fingerprint is required")
	}
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		for _, cb := range callbacks {
			if err := cb(hostname, remote, key); err != nil {
				return err
			}
		}
		return nil
	}, nil
}
