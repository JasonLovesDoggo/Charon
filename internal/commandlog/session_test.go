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
	if !strings.Contains(log.Path, filepath.Join("alice_example.com", "20260628T170000Z_")) {
		t.Fatalf("log path = %q", log.Path)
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
