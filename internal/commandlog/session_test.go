package commandlog

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOpenWritesRawBytesWithRestrictedPermissions(t *testing.T) {
	dir := t.TempDir()
	log, err := Open(dir, "alice@example.com", time.Date(2026, 6, 28, 17, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	if _, err := log.Write([]byte("printf 'hello'\n")); err != nil {
		t.Fatalf("Write() error = %v", err)
	}
	if err := log.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	body, err := os.ReadFile(log.Path)
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}
	if string(body) != "printf 'hello'\n" {
		t.Fatalf("log body = %q", body)
	}
	// Layout: <user>/<timestamp>_<id>/stdin.raw
	if filepath.Base(log.Path) != "stdin.raw" {
		t.Fatalf("log file = %q, want stdin.raw", log.Path)
	}
	sessionDir := filepath.Dir(log.Path)
	if !strings.HasPrefix(filepath.Base(sessionDir), "20260628T170000Z_") {
		t.Fatalf("session dir = %q, want 20260628T170000Z_<id>", sessionDir)
	}
	if filepath.Base(filepath.Dir(sessionDir)) != "alice_example.com" {
		t.Fatalf("user dir = %q, want alice_example.com", filepath.Dir(sessionDir))
	}
	info, err := os.Stat(log.Path)
	if err != nil {
		t.Fatalf("Stat() error = %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("file mode = %v", info.Mode().Perm())
	}
	parent, err := os.Stat(filepath.Dir(log.Path))
	if err != nil {
		t.Fatalf("Stat(parent) error = %v", err)
	}
	if parent.Mode().Perm() != 0o700 {
		t.Fatalf("directory mode = %v", parent.Mode().Perm())
	}
}

func TestSafePathSegmentUsesUnknownForEmptyNames(t *testing.T) {
	if got := safePathSegment("..."); got != "unknown" {
		t.Fatalf("safePathSegment() = %q", got)
	}
}

func TestOpenKeepsTraversalUsernamesInsideLogDirectory(t *testing.T) {
	dir := t.TempDir()
	log, err := Open(dir, "../../root/.ssh", time.Date(2026, 6, 28, 17, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	if err := log.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	rel, err := filepath.Rel(dir, log.Path)
	if err != nil {
		t.Fatalf("Rel() error = %v", err)
	}
	if strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
		t.Fatalf("log path escaped base directory: %q", log.Path)
	}
	firstSegment := strings.Split(rel, string(os.PathSeparator))[0]
	if strings.Contains(firstSegment, "/") || strings.Contains(firstSegment, "\\") {
		t.Fatalf("sanitized relative path = %q", rel)
	}
}
