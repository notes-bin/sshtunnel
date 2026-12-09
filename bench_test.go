package sshtunnel

import (
	"io"
	"net"
	"testing"
)

// 指标：握手 / 桥接的 ns/op 与 allocs/op（优化前基线）。
// 跑法：go test -bench=. -benchmem -count=6 ./... | tee /tmp/sshtunnel-report-1.txt

// BenchmarkSOCKS5Handshake 仅测 SOCKS5 握手（不含 SSH）。
func BenchmarkSOCKS5Handshake(b *testing.B) {
	req := []byte{0x05, 0x01, 0x00}
	connect := []byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x1f, 0x90}

	for b.Loop() {
		c1, c2 := net.Pipe()
		errCh := make(chan error, 1)
		go func() {
			if _, err := c1.Write(req); err != nil {
				errCh <- err
				return
			}
			buf := make([]byte, 2)
			if _, err := io.ReadFull(c1, buf); err != nil {
				errCh <- err
				return
			}
			_, err := c1.Write(connect)
			errCh <- err
		}()
		if _, err := socks5Handshake(c2); err != nil {
			b.Fatal(err)
		}
		if err := <-errCh; err != nil {
			b.Fatal(err)
		}
		_ = c1.Close()
		_ = c2.Close()
	}
}

// BenchmarkBridge1K 双向 bridge 拷贝 1KiB（net.Pipe，无 SSH）。
func BenchmarkBridge1K(b *testing.B) {
	payload := make([]byte, 1024)
	for i := range payload {
		payload[i] = byte(i)
	}

	for b.Loop() {
		leftA, leftB := net.Pipe()
		rightA, rightB := net.Pipe()

		done := make(chan struct{})
		go func() {
			bridge(discardLogger{}, leftB, rightA)
			close(done)
		}()
		go func() { _, _ = io.Copy(io.Discard, rightB) }()

		if _, err := leftA.Write(payload); err != nil {
			b.Fatal(err)
		}
		_ = leftA.Close()
		_ = rightB.Close()
		<-done
	}
}

// BenchmarkForwardLocalEcho 经进程内 SSH 的 -L 回显数据面（长连接，避免短连接耗尽端口）。
func BenchmarkForwardLocalEcho(b *testing.B) {
	const password = "secret"
	sshSrv := startTestSSHServer(b, password)
	echoAddr := startEchoServer(b)
	client := dialTestClient(b, sshSrv, password)

	fwd, err := client.ForwardLocal(b.Context(), "127.0.0.1:0", echoAddr)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = fwd.Close() })

	conn, err := net.Dial("tcp", fwd.Addr().String())
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = conn.Close() })

	payload := []byte("bench-ping")
	buf := make([]byte, len(payload))
	for b.Loop() {
		if _, err := conn.Write(payload); err != nil {
			b.Fatal(err)
		}
		if _, err := io.ReadFull(conn, buf); err != nil {
			b.Fatal(err)
		}
	}
}
