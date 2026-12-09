package sshtunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// 可识别的哨兵错误（sentinel errors），便于调用方用 errors.Is 判断。
var (
	// ErrClosed 表示 Client 已关闭，不能再挂载转发。
	ErrClosed = errors.New("sshtunnel: client closed")
	// ErrNoAuth 表示 Dial 时未配置任何认证方式。
	ErrNoAuth = errors.New("sshtunnel: no authentication method configured")
	// ErrNoHostKey 表示 Dial 时未配置主机密钥校验。
	ErrNoHostKey = errors.New("sshtunnel: host key verification not configured")
)

// Client 表示一条可挂载多条转发的 SSH 会话。
//
// 内部持有 *ssh.Client，以及当前活跃的 Forward 集合。一条 Client 上可同时
// 运行本地转发、远程转发与 SOCKS5。含互斥锁与状态，禁止值拷贝；请始终以指针使用。
type Client struct {
	noCopy noCopy

	ssh         *ssh.Client   // 底层 SSH 客户端；拨号与远端 Listen 都经由此对象
	logger      Logger        // 诊断日志；默认 discardLogger
	dialTimeout time.Duration // TCP/SSH 握手及转发侧 dial 超时

	mu       sync.Mutex
	forwards map[*Forward]struct{} // 活跃转发集合；Close 时统一关闭
	isClosed bool
}

// Dial 建立 SSH 会话。addr 形如 "host:22" 或 "user@host:22"；端口缺省为 22。
//
// 流程概要：
//  1. 应用 Option，校验至少一种认证与 host key 回调；
//  2. 解析地址得到 host/port/user（WithUser 可覆盖 user）；
//  3. 用 net.Dialer 在 ctx 下建立 TCP，再 ssh.NewClientConn 完成握手；
//  4. 握手阶段对底层 conn 设置 deadline（取 dialTimeout 与 ctx deadline 的较早者），
//     并用 AfterFunc 在 ctx 取消时关闭 conn；成功后清除 deadline。
//
// ctx 取消或超时时中止拨号与握手。失败时返回带 sshtunnel: 前缀的包装错误，
// 或 ErrNoAuth / ErrNoHostKey。显式端口 0 非法（与「未写端口」不同）。
func Dial(ctx context.Context, addr string, opts ...Option) (*Client, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cfg := defaultDialConfig()
	for _, opt := range opts {
		if err := opt(cfg); err != nil {
			return nil, err
		}
	}
	if len(cfg.auths) == 0 {
		return nil, ErrNoAuth
	}
	if !cfg.hasHostKey || cfg.hostKeyCallback == nil {
		return nil, ErrNoHostKey
	}

	ep, err := parseEndpoint(addr)
	if err != nil {
		return nil, err
	}
	if !ep.hasPort {
		ep.port = 22
	} else if ep.port == 0 {
		return nil, fmt.Errorf("sshtunnel: invalid port 0 in %q", addr)
	}
	user := ep.user
	if cfg.hasUser {
		user = cfg.user
	}
	if user == "" {
		return nil, fmt.Errorf("sshtunnel: ssh user is required (use user@host or WithUser)")
	}

	// Timeout 字段仅对 ssh.Dial* 封装生效；本路径自管 TCP + NewClientConn，
	// 握手超时由 Dialer.Timeout、SetDeadline 与 ctx 共同保证。
	sshCfg := &ssh.ClientConfig{
		User:            user,
		Auth:            cfg.auths,
		HostKeyCallback: cfg.hostKeyCallback,
	}

	tcpAddr := ep.addr()
	dialer := &net.Dialer{Timeout: cfg.dialTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", tcpAddr)
	if err != nil {
		return nil, fmt.Errorf("sshtunnel: dial %s: %w", tcpAddr, err)
	}

	// TCP 已连上但 ctx 已取消：立刻关闭，避免泄漏半开连接。
	if err := ctx.Err(); err != nil {
		_ = conn.Close()
		return nil, err
	}

	// 将剩余超时应用到 SSH 握手（取 dialTimeout 与 ctx deadline 的较早者）。
	deadline := time.Now().Add(cfg.dialTimeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)

	// 无 deadline 的 cancel 也能打断 NewClientConn（靠关闭底层 conn）。
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	sshConn, chans, reqs, err := ssh.NewClientConn(conn, tcpAddr, sshCfg)
	if err != nil {
		_ = conn.Close()
		if cerr := ctx.Err(); cerr != nil {
			return nil, cerr
		}
		return nil, fmt.Errorf("sshtunnel: ssh handshake: %w", err)
	}
	_ = conn.SetDeadline(time.Time{}) // 清除 deadline，会话进入长连接模式

	sshClient := ssh.NewClient(sshConn, chans, reqs)
	return &Client{
		ssh:         sshClient,
		logger:      cfg.logger,
		dialTimeout: cfg.dialTimeout,
		forwards:    make(map[*Forward]struct{}),
	}, nil
}

// Close 关闭所有转发并断开 SSH；可重复调用（幂等）。
//
// 先标记关闭并快照转发表，再逐个 Forward.shutdown，最后关闭底层 SSH。
// 已建立的 bridge 连接会因 SSH 关闭而结束；单条 Forward.Close 不强制等待
// in-flight bridge 完成。多错误时用 errors.Join 合并返回。
func (c *Client) Close() error {
	c.mu.Lock()
	if c.isClosed {
		c.mu.Unlock()
		return nil
	}
	c.isClosed = true
	forwards := c.forwards
	c.forwards = nil
	c.mu.Unlock()

	errs := []error{}
	for f := range forwards {
		if err := f.shutdown(); err != nil {
			errs = append(errs, err)
		}
	}
	if err := c.ssh.Close(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// withDialTimeout 为转发侧拨号套上 Client 的 dialTimeout。
// 与父 ctx 取较早截止：若 dialTimeout <= 0 则直接返回原 ctx。
func (c *Client) withDialTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if c.dialTimeout <= 0 {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, c.dialTimeout)
}

// track 将转发登记到 Client；若已关闭则返回 ErrClosed，调用方应回滚 listener。
func (c *Client) track(f *Forward) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.isClosed {
		return ErrClosed
	}
	c.forwards[f] = struct{}{}
	return nil
}

// untrack 从活跃集合移除转发；由 Forward.shutdown 在关闭完成后调用。
func (c *Client) untrack(f *Forward) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.forwards, f)
}

// ensureOpen 在挂载转发前检查 Client 是否仍可用。
func (c *Client) ensureOpen() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.isClosed {
		return ErrClosed
	}
	return nil
}
