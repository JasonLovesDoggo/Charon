package main

import (
	"bytes"
	"context"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"charon/internal/config"
)

func TestOpenListenerFallsBackToListenAddress(t *testing.T) {
	t.Setenv(listenerFDEnv, "")
	cfg := config.Defaults()
	cfg.Listen.Address = "127.0.0.1:0"

	listener, inherited, err := openListener(context.Background(), cfg)
	if err != nil {
		t.Fatalf("openListener() error = %v", err)
	}
	defer listener.Close()
	if inherited {
		t.Fatal("openListener() inherited listener with empty env")
	}
	if listener.Addr().String() == "" {
		t.Fatal("listener address is empty")
	}
}

func TestOpenListenerUsesInheritedFD(t *testing.T) {
	base, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	defer base.Close()
	tcpListener, ok := base.(*net.TCPListener)
	if !ok {
		t.Fatalf("listener type = %T", base)
	}
	file, err := tcpListener.File()
	if err != nil {
		t.Fatalf("File() error = %v", err)
	}
	t.Setenv(listenerFDEnv, strconv.FormatUint(uint64(file.Fd()), 10))

	listener, inherited, err := openListener(context.Background(), config.Defaults())
	if err != nil {
		t.Fatalf("openListener() error = %v", err)
	}
	_ = file.Close()
	defer listener.Close()
	if !inherited {
		t.Fatal("openListener() did not inherit listener")
	}
	if listener.Addr().String() != base.Addr().String() {
		t.Fatalf("listener address = %q, want %q", listener.Addr(), base.Addr())
	}

	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			accepted <- conn
		}
	}()
	client, err := net.DialTimeout("tcp", base.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("DialTimeout() error = %v", err)
	}
	defer client.Close()
	select {
	case conn := <-accepted:
		conn.Close()
	case <-time.After(time.Second):
		t.Fatal("inherited listener did not accept connection")
	}
}

func TestOpenListenerRejectsInvalidInheritedFD(t *testing.T) {
	t.Setenv(listenerFDEnv, "nope")
	_, _, err := openListener(context.Background(), config.Defaults())
	if err == nil {
		t.Fatal("openListener() error = nil")
	}
}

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
