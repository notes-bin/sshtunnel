package sshtunnel

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"
)

// SOCKS5 协议常量（RFC 1928）。本实现仅支持无认证 + CONNECT，不支持 UDP ASSOCIATE。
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

// ListenSOCKS 在 localAddr 提供 SOCKS5 代理（仅 CONNECT），经 SSH 拨号目标（等价 ssh -D）。
//
// 数据路径：本机 SOCKS 客户端 → 本地 listener → 握手解析目标 →
// SSH direct-tcpip → 目标主机。每条 SOCKS 连接的目标可不同（动态转发）。
//
// 安全：本实现固定无认证。绑定非回环地址（如 0.0.0.0）等于把跳板变成
// 可达网络上的开放代理，可被滥用于访问内网；默认应监听 127.0.0.1 / ::1。
//
// 生命周期绑定 ctx：ctx 取消后停止 Accept；Close 也会取消派生上下文。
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

// serveSOCKS 循环 Accept SOCKS 客户端连接。
func (f *Forward) serveSOCKS(ctx context.Context) {
	defer close(f.done)
	closeListenerOnDone(ctx, f)

	for {
		conn, err := f.ln.Accept()
		if err != nil {
			if f.acceptFailedUnexpected(ctx) {
				f.client.logger.Printf("sshtunnel: socks accept: %v", err)
			}
			return
		}
		go f.handleSOCKSConn(ctx, conn)
	}
}

// handleSOCKSConn 完成 SOCKS5 握手，经 SSH 拨目标，回复成功后再 bridge。
//
// 握手阶段对 conn 设置 dialTimeout 作为 deadline，防止慢客户端占住 goroutine；
// 进入 bridge 前清除 deadline。拨号失败时回复 connection refused。
// bridge 会 Close 两端，故成功路径将 conn 置 nil，避免 defer 二次关闭。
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
	_ = conn.SetDeadline(time.Time{}) // 清除握手 deadline，进入 bridge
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

	// bridge 会 Close 两端；避免 defer 再关
	c := conn
	conn = nil
	bridge(f.client.logger, c, remote)
}

// socks5Handshake 完成无认证协商与 CONNECT 请求解析，返回 host:port。
//
// 步骤：读 VER/NMETHODS → 仅当客户端提供 METHOD 0x00 时选之，否则回 0xFF →
// 读 CONNECT 请求头 → 按 ATYP 读地址 → 读端口。
// 不支持的命令/地址类型会先写 REP 再返回错误。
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
	noAuth := false
	for _, m := range buf[:nMethods] {
		if m == 0x00 {
			noAuth = true
			break
		}
	}
	if !noAuth {
		_, _ = conn.Write([]byte{socks5Version, socks5NoAcceptableMethods})
		return "", fmt.Errorf("sshtunnel: socks no acceptable auth method")
	}
	if _, err := conn.Write([]byte{socks5Version, 0x00}); err != nil {
		return "", err
	}

	if _, err := io.ReadFull(conn, buf[:4]); err != nil {
		return "", err
	}
	if buf[0] != socks5Version {
		return "", fmt.Errorf("sshtunnel: unsupported socks request ver=%d", buf[0])
	}
	cmd, atyp := buf[1], buf[3]
	// 先读完地址与端口再决定是否拒绝，避免对端仍在写请求时双方互等（如 net.Pipe）。
	host, err := readSocksAddr(conn, atyp, buf)
	if err != nil {
		// 未知 ATYP 无法可靠排空后续字节，不写 REP，由上层关连接即可。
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

// errSocksAddrType 表示 ATYP 不受支持。
var errSocksAddrType = errors.New("sshtunnel: unsupported socks address type")

// readSocksAddr 按 ATYP 读取目标地址；空域名返回 host=""（不报错，由上层回 REP）。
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
		return "", fmt.Errorf("%w %d", errSocksAddrType, atyp)
	}
}

// socks5Reply 写入 SOCKS5 应答；BND.ADDR/PORT 固定填 0.0.0.0:0（对 CONNECT 足够）。
func socks5Reply(conn net.Conn, rep byte) error {
	_, err := conn.Write([]byte{
		socks5Version, rep, 0x00, socks5IPv4,
		0, 0, 0, 0,
		0, 0,
	})
	return err
}
