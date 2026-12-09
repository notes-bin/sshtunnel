package sshtunnel

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
)

const (
	socks5Version = 0x05
	socks5Connect = 0x01
	socks5IPv4    = 0x01
	socks5Domain  = 0x03
	socks5IPv6    = 0x04
)

// ListenSOCKS 在 localAddr 提供 SOCKS5 代理（仅 CONNECT），经 SSH 拨号目标（等价 ssh -D）。
func (c *Client) ListenSOCKS(ctx context.Context, localAddr string) (*Forward, error) {
	if err := c.ensureOpen(); err != nil {
		return nil, err
	}
	if localAddr == "" {
		return nil, fmt.Errorf("sshtunnel: local address is required")
	}

	ln, err := net.Listen("tcp", localAddr)
	if err != nil {
		return nil, fmt.Errorf("sshtunnel: listen socks %s: %w", localAddr, err)
	}

	runCtx, cancel := context.WithCancel(ctx)
	f := &Forward{
		client: c,
		ln:     ln,
		addr:   ln.Addr(),
		cancel: cancel,
		done:   make(chan struct{}),
	}
	if err := c.track(f); err != nil {
		cancel()
		_ = ln.Close()
		return nil, err
	}

	go f.serveSOCKS(runCtx)
	return f, nil
}

func (f *Forward) serveSOCKS(ctx context.Context) {
	defer close(f.done)
	go func() {
		<-ctx.Done()
		_ = f.ln.Close()
	}()

	for {
		conn, err := f.ln.Accept()
		if err != nil {
			if !f.closed.Load() {
				f.client.logger.Printf("sshtunnel: socks accept: %v", err)
			}
			return
		}
		go f.handleSOCKSConn(conn)
	}
}

func (f *Forward) handleSOCKSConn(conn net.Conn) {
	defer func() {
		if conn != nil {
			_ = conn.Close()
		}
	}()

	target, err := socks5Handshake(conn)
	if err != nil {
		f.client.logger.Printf("sshtunnel: socks handshake: %v", err)
		return
	}

	remote, err := f.client.ssh.Dial("tcp", target)
	if err != nil {
		_ = socks5Reply(conn, 0x05) // connection refused
		f.client.logger.Printf("sshtunnel: socks dial %s: %v", target, err)
		return
	}
	if err := socks5Reply(conn, 0x00); err != nil {
		_ = remote.Close()
		return
	}

	// bridge 会 Close 两端；避免 defer 再关
	c := conn
	conn = nil
	bridge(f.client.logger, c, remote)
}

// socks5Handshake 完成无认证协商与 CONNECT，返回 host:port。
func socks5Handshake(conn net.Conn) (string, error) {
	buf := make([]byte, 258)
	if _, err := io.ReadFull(conn, buf[:2]); err != nil {
		return "", err
	}
	if buf[0] != socks5Version {
		return "", fmt.Errorf("sshtunnel: unsupported socks version %d", buf[0])
	}
	nMethods := int(buf[1])
	if _, err := io.ReadFull(conn, buf[:nMethods]); err != nil {
		return "", err
	}
	// 选择无认证
	if _, err := conn.Write([]byte{socks5Version, 0x00}); err != nil {
		return "", err
	}

	if _, err := io.ReadFull(conn, buf[:4]); err != nil {
		return "", err
	}
	if buf[0] != socks5Version || buf[1] != socks5Connect {
		return "", fmt.Errorf("sshtunnel: unsupported socks request ver=%d cmd=%d", buf[0], buf[1])
	}

	var host string
	switch buf[3] {
	case socks5IPv4:
		if _, err := io.ReadFull(conn, buf[:4]); err != nil {
			return "", err
		}
		host = net.IP(buf[:4]).String()
	case socks5Domain:
		if _, err := io.ReadFull(conn, buf[:1]); err != nil {
			return "", err
		}
		l := int(buf[0])
		if _, err := io.ReadFull(conn, buf[:l]); err != nil {
			return "", err
		}
		host = string(buf[:l])
	case socks5IPv6:
		if _, err := io.ReadFull(conn, buf[:16]); err != nil {
			return "", err
		}
		host = net.IP(buf[:16]).String()
	default:
		return "", fmt.Errorf("sshtunnel: unsupported address type %d", buf[3])
	}

	if _, err := io.ReadFull(conn, buf[:2]); err != nil {
		return "", err
	}
	port := binary.BigEndian.Uint16(buf[:2])
	return net.JoinHostPort(host, strconv.Itoa(int(port))), nil
}

func socks5Reply(conn net.Conn, rep byte) error {
	// VER REP RSV ATYP BND.ADDR BND.PORT — 使用 0.0.0.0:0
	_, err := conn.Write([]byte{
		socks5Version, rep, 0x00, socks5IPv4,
		0, 0, 0, 0,
		0, 0,
	})
	return err
}
