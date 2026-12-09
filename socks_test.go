package sshtunnel

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"
)

func TestSOCKS5HandshakeIPv4(t *testing.T) {
	t.Parallel()
	c1, c2 := net.Pipe()
	t.Cleanup(func() {
		_ = c1.Close()
		_ = c2.Close()
	})

	errCh := make(chan error, 1)
	go func() {
		// method negotiation
		if _, err := c1.Write([]byte{0x05, 0x01, 0x00}); err != nil {
			errCh <- err
			return
		}
		buf := make([]byte, 2)
		if _, err := io.ReadFull(c1, buf); err != nil {
			errCh <- err
			return
		}
		if !bytes.Equal(buf, []byte{0x05, 0x00}) {
			errCh <- io.ErrUnexpectedEOF
			return
		}
		// CONNECT 127.0.0.1:8080
		req := []byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x1f, 0x90}
		if _, err := c1.Write(req); err != nil {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	target, err := socks5Handshake(c2)
	if err != nil {
		t.Fatal(err)
	}
	if target != "127.0.0.1:8080" {
		t.Fatalf("got %q", target)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
}

func TestSOCKS5HandshakeDomain(t *testing.T) {
	t.Parallel()
	c1, c2 := net.Pipe()
	t.Cleanup(func() {
		_ = c1.Close()
		_ = c2.Close()
	})

	go func() {
		_, _ = c1.Write([]byte{0x05, 0x01, 0x00})
		buf := make([]byte, 2)
		_, _ = io.ReadFull(c1, buf)
		host := "example.com"
		req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}
		req = append(req, host...)
		var port [2]byte
		binary.BigEndian.PutUint16(port[:], 443)
		req = append(req, port[:]...)
		_, _ = c1.Write(req)
	}()

	target, err := socks5Handshake(c2)
	if err != nil {
		t.Fatal(err)
	}
	if target != "example.com:443" {
		t.Fatalf("got %q", target)
	}
}

func TestSOCKS5HandshakeRejectsNoAuthMethod(t *testing.T) {
	t.Parallel()
	c1, c2 := net.Pipe()
	t.Cleanup(func() {
		_ = c1.Close()
		_ = c2.Close()
	})

	replyCh := make(chan []byte, 1)
	go func() {
		_, _ = c1.Write([]byte{0x05, 0x01, 0x02}) // 仅用户名密码
		buf := make([]byte, 2)
		_, _ = io.ReadFull(c1, buf)
		replyCh <- buf
	}()

	_, err := socks5Handshake(c2)
	if err == nil {
		t.Fatal("expected error")
	}
	reply := <-replyCh
	if !bytes.Equal(reply, []byte{0x05, 0xFF}) {
		t.Fatalf("want 0xFF method reply, got %#v", reply)
	}
}

func TestSOCKS5HandshakeRejectsUnsupportedCommand(t *testing.T) {
	t.Parallel()
	c1, c2 := net.Pipe()
	t.Cleanup(func() {
		_ = c1.Close()
		_ = c2.Close()
	})

	replyCh := make(chan []byte, 1)
	go func() {
		_, _ = c1.Write([]byte{0x05, 0x01, 0x00})
		buf := make([]byte, 2)
		_, _ = io.ReadFull(c1, buf)
		// BIND 命令 0x02
		_, _ = c1.Write([]byte{0x05, 0x02, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x50})
		rep := make([]byte, 10)
		_, _ = io.ReadFull(c1, rep)
		replyCh <- rep
	}()

	_, err := socks5Handshake(c2)
	if err == nil {
		t.Fatal("expected error")
	}
	rep := <-replyCh
	if rep[1] != socks5RepCommandNotSupported {
		t.Fatalf("want REP 0x07, got %#v", rep)
	}
}

func TestSOCKS5HandshakeRejectsEmptyDomain(t *testing.T) {
	t.Parallel()
	c1, c2 := net.Pipe()
	t.Cleanup(func() {
		_ = c1.Close()
		_ = c2.Close()
	})

	replyCh := make(chan []byte, 1)
	go func() {
		_, _ = c1.Write([]byte{0x05, 0x01, 0x00})
		buf := make([]byte, 2)
		_, _ = io.ReadFull(c1, buf)
		_, _ = c1.Write([]byte{0x05, 0x01, 0x00, 0x03, 0x00, 0x00, 0x50})
		rep := make([]byte, 10)
		_, _ = io.ReadFull(c1, rep)
		replyCh <- rep
	}()

	_, err := socks5Handshake(c2)
	if err == nil {
		t.Fatal("expected error")
	}
	rep := <-replyCh
	if rep[1] != socks5RepGeneralFailure {
		t.Fatalf("want REP 0x01, got %#v", rep)
	}
}

func TestSOCKS5HandshakeIPv6(t *testing.T) {
	t.Parallel()
	c1, c2 := net.Pipe()
	t.Cleanup(func() {
		_ = c1.Close()
		_ = c2.Close()
	})

	go func() {
		_, _ = c1.Write([]byte{0x05, 0x01, 0x00})
		buf := make([]byte, 2)
		_, _ = io.ReadFull(c1, buf)
		req := []byte{0x05, 0x01, 0x00, 0x04}
		req = append(req, make([]byte, 15)...)
		req = append(req, 1) // ::1
		req = append(req, 0x00, 0x50)
		_, _ = c1.Write(req)
	}()

	target, err := socks5Handshake(c2)
	if err != nil {
		t.Fatal(err)
	}
	if target != "[::1]:80" {
		t.Fatalf("got %q", target)
	}
}
