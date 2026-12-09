package sshtunnel

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"
)

func TestSocks5HandshakeIPv4(t *testing.T) {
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

func TestSocks5HandshakeDomain(t *testing.T) {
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
