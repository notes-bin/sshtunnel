package sshtunnel

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"time"
)

// SOCKS5（RFC 1928）：仅无认证 + CONNECT。
const (
	socks5Version = 0x05
	socks5Connect = 0x01
	socks5IPv4    = 0x01
	socks5Domain  = 0x03
	socks5IPv6    = 0x04

	socks5RepSuccess             = 0x00
	socks5RepGeneralFailure      = 0x01
	socks5RepConnRefused         = 0x05
	socks5RepCommandNotSupported = 0x07
	socks5NoAcceptableMethods    = 0xFF
)

var (
	socks5AuthOK     = []byte{socks5Version, 0x00}
	socks5AuthReject = []byte{socks5Version, socks5NoAcceptableMethods}
)

// ListenSOCKS 在 localAddr 提供 SOCKS5 代理（仅 CONNECT），经 SSH 拨号目标（等价 ssh -D）。
//
// 固定无认证：勿绑定非回环地址，否则等于开放代理。生命周期绑定 ctx。
func (c *Client) ListenSOCKS(ctx context.Context, localAddr string) (*Forward, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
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
	return c.startForward(ctx, ln, "socks", func(f *Forward) func(context.Context, net.Conn) {
		return f.handleSOCKSConn
	})
}

func (f *Forward) handleSOCKSConn(ctx context.Context, conn net.Conn) {
	defer func() {
		if conn != nil {
			_ = conn.Close()
		}
	}()

	if d := f.client.dialTimeout; d > 0 {
		_ = conn.SetDeadline(time.Now().Add(d))
	}
	target, err := socks5Handshake(conn)
	_ = conn.SetDeadline(time.Time{})
	if err != nil {
		f.client.logger.Printf("sshtunnel: socks handshake: %v", err)
		return
	}

	dialCtx, cancel := f.client.withDialTimeout(ctx)
	defer cancel()
	remote, err := f.client.ssh.DialContext(dialCtx, "tcp", target)
	if err != nil {
		_ = socks5Reply(conn, socks5RepConnRefused)
		f.client.logger.Printf("sshtunnel: socks dial %s: %v", target, err)
		return
	}
	if err := socks5Reply(conn, socks5RepSuccess); err != nil {
		_ = remote.Close()
		return
	}
	// 所有权交给 bridge，避免 defer 二次 Close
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
	if !slices.Contains(buf[:nMethods], 0x00) {
		_, _ = conn.Write(socks5AuthReject)
		return "", fmt.Errorf("sshtunnel: socks no acceptable auth method")
	}
	if _, err := conn.Write(socks5AuthOK); err != nil {
		return "", err
	}

	if _, err := io.ReadFull(conn, buf[:4]); err != nil {
		return "", err
	}
	if buf[0] != socks5Version {
		return "", fmt.Errorf("sshtunnel: unsupported socks request ver=%d", buf[0])
	}
	cmd, atyp := buf[1], buf[3]
	// 先读完地址与端口再拒绝，避免 net.Pipe 类场景双方互等。
	host, err := readSocksAddr(conn, atyp, buf)
	if err != nil {
		return "", err
	}
	if _, err := io.ReadFull(conn, buf[:2]); err != nil {
		return "", err
	}
	port := binary.BigEndian.Uint16(buf[:2])

	if cmd != socks5Connect {
		_ = socks5Reply(conn, socks5RepCommandNotSupported)
		return "", fmt.Errorf("sshtunnel: unsupported socks request ver=%d cmd=%d", socks5Version, cmd)
	}
	if host == "" {
		_ = socks5Reply(conn, socks5RepGeneralFailure)
		return "", fmt.Errorf("sshtunnel: empty socks domain")
	}
	return net.JoinHostPort(host, strconv.Itoa(int(port))), nil
}

func readSocksAddr(conn net.Conn, atyp byte, buf []byte) (string, error) {
	switch atyp {
	case socks5IPv4:
		if _, err := io.ReadFull(conn, buf[:4]); err != nil {
			return "", err
		}
		return net.IP(buf[:4]).String(), nil
	case socks5Domain:
		if _, err := io.ReadFull(conn, buf[:1]); err != nil {
			return "", err
		}
		l := int(buf[0])
		if l == 0 {
			return "", nil
		}
		if _, err := io.ReadFull(conn, buf[:l]); err != nil {
			return "", err
		}
		return string(buf[:l]), nil
	case socks5IPv6:
		if _, err := io.ReadFull(conn, buf[:16]); err != nil {
			return "", err
		}
		return net.IP(buf[:16]).String(), nil
	default:
		return "", fmt.Errorf("sshtunnel: unsupported socks address type %d", atyp)
	}
}

func socks5Reply(conn net.Conn, rep byte) error {
	_, err := conn.Write([]byte{
		socks5Version, rep, 0x00, socks5IPv4,
		0, 0, 0, 0,
		0, 0,
	})
	return err
}
