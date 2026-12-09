package sshtunnel

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"time"
)

// SOCKS5（RFC 1928）协议常量：本实现仅支持无认证（method 0x00）与 CONNECT 命令。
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

// 预编码的方法协商响应，避免每次握手分配。
var (
	socks5AuthOK     = []byte{socks5Version, 0x00}                      // 选定无认证
	socks5AuthReject = []byte{socks5Version, socks5NoAcceptableMethods} // 无可接受方法
)

// ForwardDynamic 在 localAddr 提供 SOCKS5 代理（仅 CONNECT），经 SSH 拨号目标（等价 ssh -D）。
//
// 固定无认证：勿绑定非回环地址，否则等于开放代理。生命周期绑定 ctx。
// Listen / ensureOpen / startForward 路径与 ForwardLocal 对齐。
func (c *Client) ForwardDynamic(ctx context.Context, localAddr string) (*Forward, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := c.ensureOpen(); err != nil {
		return nil, err
	}
	if localAddr == "" {
		return nil, errors.New("sshtunnel: local address is required")
	}

	ln, err := net.Listen("tcp", localAddr)
	if err != nil {
		return nil, fmt.Errorf("sshtunnel: listen socks %q: %w", localAddr, err)
	}
	if err := c.ensureOpen(); err != nil {
		_ = ln.Close()
		return nil, err
	}
	return c.startForward(ctx, ln, "socks", func(f *Forward) func(context.Context, net.Conn) {
		return f.handleSOCKSConn
	})
}

// handleSOCKSConn 处理单条 SOCKS 客户端连接。
//
// 阶段划分：
//  1. 设 deadline + AfterFunc，使超时 / ctx 取消能打断握手中的阻塞读；
//  2. socks5Handshake 完成方法协商与 CONNECT，得到目标 host:port；
//  3. 清除 deadline（失败则不进入 bridge，避免继承握手截止时间）；
//  4. 经 SSH Dial 目标；失败回 Conn Refused，成功回 Success；
//  5. 注销 AfterFunc 后 bridge——与 -L/-R 一致，已建桥接不因 Forward ctx 取消强杀。
//
// defer 关闭 conn；进入 bridge 前将 conn 置 nil，避免 defer 与 bridge 双重 Close。
func (f *Forward) handleSOCKSConn(ctx context.Context, conn net.Conn) {
	defer func() {
		if conn != nil {
			_ = conn.Close()
		}
	}()

	if err := ctx.Err(); err != nil {
		return
	}

	// 握手截止取 dialTimeout 与 ctx.Deadline 较早者；取消时关掉 conn 打断 ReadFull。
	if err := conn.SetDeadline(connDeadline(ctx, f.client.dialTimeout)); err != nil {
		f.client.logger.Printf("sshtunnel: socks set deadline: %v", err)
		return
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	target, err := socks5Handshake(conn)
	clearErr := conn.SetDeadline(time.Time{})
	// 先处理握手错误；勿因 clear deadline 失败掩盖真实握手失败原因。
	if err != nil {
		f.client.logger.Printf("sshtunnel: socks handshake: %v", err)
		return
	}
	if clearErr != nil {
		// 握手已成功：清 deadline 失败则勿进入 bridge，避免继承握手截止时间。
		f.client.logger.Printf("sshtunnel: socks clear deadline: %v", clearErr)
		return
	}
	if err := ctx.Err(); err != nil {
		return
	}

	dialCtx, cancel := f.client.withDialTimeout(ctx)
	defer cancel()
	remote, err := f.client.ssh.DialContext(dialCtx, "tcp", target)
	if err != nil {
		_ = socks5Reply(conn, socks5RepConnRefused)
		f.client.logger.Printf("sshtunnel: socks dial %q: %v", target, err)
		return
	}
	if err := socks5Reply(conn, socks5RepSuccess); err != nil {
		_ = remote.Close()
		f.client.logger.Printf("sshtunnel: socks reply: %v", err)
		return
	}
	// 进入 bridge 前注销 AfterFunc，已建桥接不随 Forward ctx 取消被强杀。
	_ = stop()
	c := conn
	conn = nil // 所有权交给 bridge；defer 不再关闭
	bridge(f.client.logger, c, remote)
}

// socks5Handshake 完成无认证协商与 CONNECT 请求解析，返回 "host:port"。
//
// 协议步骤（RFC 1928）：
//  1. 读 VER + NMETHODS，再读 METHODS 列表；必须包含 0x00，否则回 0xFF 并失败；
//  2. 回 VER + METHOD(0x00)；
//  3. 读请求头 VER/CMD/RSV/ATYP，再读地址与端口；
//  4. 非 CONNECT 时先读完地址再回 Command Not Supported，避免双方互等（如 net.Pipe）。
func socks5Handshake(conn net.Conn) (string, error) {
	buf := make([]byte, 258) // 足够容纳最长域名地址段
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
		return "", errors.New("sshtunnel: socks no acceptable auth method")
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
	// 先读完地址与端口再按 cmd 拒绝，避免请求未读完导致客户端阻塞。
	host, err := readSOCKSAddr(conn, atyp, buf)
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
		return "", errors.New("sshtunnel: empty socks domain")
	}
	return net.JoinHostPort(host, strconv.Itoa(int(port))), nil
}

// readSOCKSAddr 按 ATYP 从 conn 读取目标主机字符串。
// IPv4 / IPv6 转为点分或冒分文本；域名先读 1 字节长度再读本体；长度 0 返回空串由上层拒绝。
func readSOCKSAddr(conn net.Conn, atyp byte, buf []byte) (string, error) {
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

// socks5Reply 向客户端发送最简成功/失败响应。
// BND.ADDR / BND.PORT 固定填 IPv4 全零：CONNECT 代理场景客户端通常忽略绑定地址。
func socks5Reply(conn net.Conn, rep byte) error {
	_, err := conn.Write([]byte{
		socks5Version, rep, 0x00, socks5IPv4,
		0, 0, 0, 0,
		0, 0,
	})
	return err
}
