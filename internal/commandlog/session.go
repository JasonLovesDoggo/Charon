package commandlog

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type SessionLog struct {
	StartedAt time.Time
	file      *os.File
	ID        string
	Username  string
	Path      string
	mu        sync.Mutex
}

func Open(directory string, username string, now time.Time) (*SessionLog, error) {
	id, err := randomID()
	if err != nil {
		return nil, err
	}
	// Each session gets its own directory, <user>/<timestamp>_<id>/, so its raw
	// log and the sidecars derived from it (stdin.commands.jsonl, stdin.llm.
	// summary.json, ...) group together instead of sharing a long filename prefix.
	safeUser := safePathSegment(username)
	userDir := filepath.Join(directory, safeUser)
	sessionDir := filepath.Join(userDir, fmt.Sprintf("%s_%s", now.UTC().Format("20060102T150405Z"), id))
	if err := os.MkdirAll(sessionDir, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(userDir, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(sessionDir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(sessionDir, "stdin.raw")
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	return &SessionLog{
		ID:        id,
		Username:  username,
		StartedAt: now.UTC(),
		Path:      path,
		file:      file,
	}, nil
}

// Write serializes concurrent writers. A single client connection can open
// several session channels, each teeing stdin here, and exec-request logging
// runs on a separate goroutine from the stdin copy; without this lock their
// byte streams would interleave and corrupt command extraction.
func (l *SessionLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.file.Write(p)
}

func (l *SessionLog) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.file.Close()
}

func safePathSegment(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
			continue
		}
		b.WriteByte('_')
	}
	out := strings.Trim(b.String(), ".")
	if out == "" {
		return "unknown"
	}
	return out
}

func randomID() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}
