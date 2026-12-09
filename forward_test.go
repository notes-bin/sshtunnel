package sshtunnel

import (
	"io"
	"net"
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

func TestListenSOCKSEcho(t *testing.T) {
	t.Parallel()
	const password = "secret"
	sshSrv := startTestSSHServer(t, password)
	echoAddr := startEchoServer(t)
	client := dialTestClient(t, sshSrv, password)

	fwd, err := client.ListenSOCKS(t.Context(), "127.0.0.1:0")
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
