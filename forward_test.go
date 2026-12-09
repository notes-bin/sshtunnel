package sshtunnel

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

func TestForwardLocalEcho(t *testing.T) {
	t.Parallel()
	const password = "secret"
	sshSrv := startTestSSHServer(t, password)
	echoAddr := startEchoServer(t)
	client := dialTestClient(t, sshSrv, password)

	fwd, err := client.ForwardLocal(t.Context(), "127.0.0.1:0", echoAddr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fwd.Close() })

	conn, err := net.DialTimeout("tcp", fwd.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()

	msg := []byte("hello-local")
	if _, err := conn.Write(msg); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != string(msg) {
		t.Fatalf("got %q want %q", buf, msg)
	}
}

func TestForwardLocalContextCancel(t *testing.T) {
	t.Parallel()
	const password = "secret"
	sshSrv := startTestSSHServer(t, password)
	echoAddr := startEchoServer(t)
	client := dialTestClient(t, sshSrv, password)

	var logMu sync.Mutex
	var logs []string
	client.logger = LoggerFunc(func(format string, args ...any) {
		logMu.Lock()
		logs = append(logs, format)
		logMu.Unlock()
	})

	ctx, cancel := context.WithCancel(t.Context())
	fwd, err := client.ForwardLocal(ctx, "127.0.0.1:0", echoAddr)
	if err != nil {
		t.Fatal(err)
	}
	addr := fwd.Addr().String()
	cancel()

	deadline := time.Now().Add(2 * time.Second)
	stopped := false
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 50*time.Millisecond)
		if err != nil {
			stopped = true
			break
		}
		_ = conn.Close()
		time.Sleep(20 * time.Millisecond)
	}
	if !stopped {
		t.Fatal("forward still accepting after context cancel")
	}
	if err := fwd.Close(); err != nil {
		t.Fatalf("Close after ctx cancel: %v", err)
	}
	logMu.Lock()
	defer logMu.Unlock()
	for _, line := range logs {
		if line == "sshtunnel: %s accept: %v" {
			t.Fatalf("unexpected accept error log after ctx cancel: %v", logs)
		}
	}
}

func TestForwardAfterClientClose(t *testing.T) {
	t.Parallel()
	const password = "secret"
	sshSrv := startTestSSHServer(t, password)
	client := dialTestClient(t, sshSrv, password)
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	if err := client.Close(); err != nil {
		t.Fatalf("idempotent Close: %v", err)
	}
	_, err := client.ForwardLocal(t.Context(), "127.0.0.1:0", "127.0.0.1:1")
	if !errors.Is(err, ErrClosed) {
		t.Fatalf("ForwardLocal: want ErrClosed, got %v", err)
	}
	_, err = client.ForwardRemote(t.Context(), "127.0.0.1:0", "127.0.0.1:1")
	if !errors.Is(err, ErrClosed) {
		t.Fatalf("ForwardRemote: want ErrClosed, got %v", err)
	}
	_, err = client.ForwardDynamic(t.Context(), "127.0.0.1:0")
	if !errors.Is(err, ErrClosed) {
		t.Fatalf("ForwardDynamic: want ErrClosed, got %v", err)
	}
}

func TestForwardRemoteCloseReleasesPort(t *testing.T) {
	t.Parallel()
	const password = "secret"
	sshSrv := startTestSSHServer(t, password)
	echoAddr := startEchoServer(t)
	client := dialTestClient(t, sshSrv, password)

	fwd, err := client.ForwardRemote(t.Context(), "127.0.0.1:0", echoAddr)
	if err != nil {
		t.Fatal(err)
	}
	addr := fwd.Addr().String()
	if err := fwd.Close(); err != nil {
		t.Fatal(err)
	}

	fwd2, err := client.ForwardRemote(t.Context(), addr, echoAddr)
	if err != nil {
		t.Fatalf("re-bind after Close: %v", err)
	}
	t.Cleanup(func() { _ = fwd2.Close() })
}

// LoggerFunc 将函数适配为 Logger，供测试注入。
type LoggerFunc func(format string, args ...any)

func (f LoggerFunc) Printf(format string, args ...any) { f(format, args...) }

func TestForwardRemoteEcho(t *testing.T) {
	t.Parallel()
	const password = "secret"
	sshSrv := startTestSSHServer(t, password)
	echoAddr := startEchoServer(t)
	client := dialTestClient(t, sshSrv, password)

	fwd, err := client.ForwardRemote(t.Context(), "127.0.0.1:0", echoAddr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fwd.Close() })

	// 连远端监听地址（测试 SSH server 在本机打开的端口）
	conn, err := net.DialTimeout("tcp", fwd.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()

	msg := []byte("hello-remote")
	if _, err := conn.Write(msg); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != string(msg) {
		t.Fatalf("got %q want %q", buf, msg)
	}
}

func TestForwardDynamicEcho(t *testing.T) {
	t.Parallel()
	const password = "secret"
	sshSrv := startTestSSHServer(t, password)
	echoAddr := startEchoServer(t)
	client := dialTestClient(t, sshSrv, password)

	fwd, err := client.ForwardDynamic(t.Context(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fwd.Close() })

	conn, err := net.DialTimeout("tcp", fwd.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()

	host, port, err := net.SplitHostPort(echoAddr)
	if err != nil {
		t.Fatal(err)
	}
	ip := net.ParseIP(host).To4()
	if ip == nil {
		t.Fatalf("expected ipv4 echo addr, got %s", echoAddr)
	}
	p := mustAtoi(t, port)

	// SOCKS5 no-auth + CONNECT
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	req := []byte{0x05, 0x01, 0x00, 0x01, ip[0], ip[1], ip[2], ip[3], byte(p >> 8), byte(p)}
	if _, err := conn.Write(req); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatal(err)
	}
	if reply[1] != 0x00 {
		t.Fatalf("socks reply status %d", reply[1])
	}

	msg := []byte("hello-socks")
	if _, err := conn.Write(msg); err != nil {
		t.Fatal(err)
	}
	out := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, out); err != nil {
		t.Fatal(err)
	}
	if string(out) != string(msg) {
		t.Fatalf("got %q want %q", out, msg)
	}
}

func mustAtoi(t *testing.T, s string) int {
	t.Helper()
	var n int
	for _, c := range s {
		if c < '0' || c > '9' {
			t.Fatalf("bad port %q", s)
		}
		n = n*10 + int(c-'0')
	}
	return n
}
