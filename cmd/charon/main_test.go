package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestNewLoggerDefaultsToJSON(t *testing.T) {
	var buf bytes.Buffer
	logger := newLogger("json", &buf)
	logger.Info("hello", "answer", 42)
	got := buf.String()
	if !strings.HasPrefix(got, "{") || !strings.Contains(got, `"answer":42`) {
		t.Fatalf("json log = %q", got)
	}
}

func TestNewLoggerSupportsText(t *testing.T) {
	var buf bytes.Buffer
	logger := newLogger("text", &buf)
	logger.Info("hello", "answer", 42)
	got := buf.String()
	if strings.HasPrefix(got, "{") || !strings.Contains(got, "answer=42") {
		t.Fatalf("text log = %q", got)
	}
}
