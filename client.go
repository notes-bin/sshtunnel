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

// 可识别的哨兵错误，便于 errors.Is 判断。
var (
	// ErrClosed 表示 Client 已关闭，不能再挂载转发。
	ErrClosed = errors.New("sshtunnel: client closed")
	// ErrNoAuth 表示 Dial 时未配置任何认证方式。
	ErrNoAuth = errors.New("sshtunnel: no authentication method configured")
	// ErrNoHostKey 表示 Dial 时未配置主机密钥校验。
	ErrNoHostKey = errors.New("sshtunnel: host key verification not configured")
	// ErrNoUser 表示 Dial 时未提供 SSH 用户名（addr 无 user 且未 WithUser）。
	ErrNoUser = errors.New("sshtunnel: ssh user is required")
	// ErrNoAgentSock 表示 WithAgent 时 SSH_AUTH_SOCK 为空。
	ErrNoAgentSock = errors.New("sshtunnel: ssh_auth_sock is empty")
)

// Client 表示一条可挂载多条转发的 SSH 会话。
// 含互斥锁与状态，禁止值拷贝；请始终以指针使用（经 Dial 构造，零值不可用）。
type Client struct {
	noCopy noCopy

	ssh         *ssh.Client
	logger      Logger
	dialTimeout time.Duration

	mu       sync.Mutex
	forwards map[*Forward]struct{}
	isClosed bool
}

// Dial 建立 SSH 会话。addr 形如 "host:22" 或 "user@host:22"；未写端口默认 22，
// 显式端口 0 非法。须配置认证与 host key 校验；ctx 取消会中止拨号与握手。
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
	// ssh-agent 等资源须活过握手中的 Sign，结束后再关。
	defer func() {
		for _, c := range cfg.closers {
			_ = c.Close()
		}
	}()
	if len(cfg.authSlots) == 0 {
		return nil, ErrNoAuth
	}
	if cfg.hostKeyCallback == nil {
		return nil, ErrNoHostKey
	}

	auths := make([]ssh.AuthMethod, 0, len(cfg.authSlots))
	for _, slot := range cfg.authSlots {
		if !slot.isAgent {
			auths = append(auths, slot.method)
			continue
		}
		method, conn, err := agentAuth(ctx)
		if err != nil {
			return nil, err
		}
		auths = append(auths, method)
		cfg.closers = append(cfg.closers, conn)
	}

	ep, err := parseEndpoint(addr)
	if err != nil {
		return nil, err
	}
	if ep.hasPort && ep.port == 0 {
		return nil, fmt.Errorf("sshtunnel: invalid port 0 in %q", addr)
	}
	if !ep.hasPort {
		ep.port = 22
	}
	user := ep.user
	if cfg.hasUser {
		user = cfg.user
	}
	if user == "" {
		return nil, ErrNoUser
	}

	// 握手超时由 Dialer.Timeout、SetDeadline 与 ctx 保证（不用 ClientConfig.Timeout）。
	// 默认仅协商 SupportedAlgorithms，排除 x/crypto 标为 insecure 的算法（如 ssh-rsa/SHA-1）。
	algs := ssh.SupportedAlgorithms()
	sshCfg := &ssh.ClientConfig{
		Config: ssh.Config{
			KeyExchanges: algs.KeyExchanges,
			Ciphers:      algs.Ciphers,
			MACs:         algs.MACs,
		},
		User:              user,
		Auth:              auths,
		HostKeyCallback:   cfg.hostKeyCallback,
		HostKeyAlgorithms: algs.HostKeys,
	}

	tcpAddr := ep.addr()
	dialer := &net.Dialer{Timeout: cfg.dialTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", tcpAddr)
	if err != nil {
		return nil, fmt.Errorf("sshtunnel: dial %q: %w", tcpAddr, err)
	}

	if err := ctx.Err(); err != nil {
		_ = conn.Close()
		return nil, err
	}

	if err := conn.SetDeadline(connDeadline(ctx, cfg.dialTimeout)); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("sshtunnel: set deadline: %w", err)
	}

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
	if err := conn.SetDeadline(time.Time{}); err != nil {
		_ = sshConn.Close()
		return nil, fmt.Errorf("sshtunnel: clear deadline: %w", err)
	}

	// 握手成功窗口内若 ctx 已取消，AfterFunc 可能已关掉底层 conn；勿返回僵尸 Client。
	if !stop() {
		_ = sshConn.Close()
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return nil, context.Canceled
	}

	return &Client{
		ssh:         ssh.NewClient(sshConn, chans, reqs),
		logger:      cfg.logger,
		dialTimeout: cfg.dialTimeout,
		forwards:    make(map[*Forward]struct{}),
	}, nil
}

// Close 关闭所有转发并断开 SSH；可重复调用。
func (c *Client) Close() error {
	c.mu.Lock()
	if c.isClosed {
		c.mu.Unlock()
		return nil
	}
	c.isClosed = true
	forwards := c.forwards
	c.forwards = make(map[*Forward]struct{})
	c.mu.Unlock()

	errs := []error{}
	for f := range forwards {
		if err := f.shutdown(); err != nil {
			errs = append(errs, fmt.Errorf("sshtunnel: close forward: %w", err))
		}
	}
	if err := c.ssh.Close(); err != nil {
		errs = append(errs, fmt.Errorf("sshtunnel: close ssh: %w", err))
	}
	return errors.Join(errs...)
}

// withDialTimeout 为转发侧拨号套上 dialTimeout（与父 ctx 取较早截止）。
func (c *Client) withDialTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, c.dialTimeout)
}

// connDeadline 取 now+timeout 与 ctx.Deadline 中较早者，供 SetDeadline 使用。
func connDeadline(ctx context.Context, timeout time.Duration) time.Time {
	deadline := time.Now().Add(timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		return dl
	}
	return deadline
}

// ensureOpen 在 Listen 前检查 Client 是否仍可用（保证 -L/-R/-D 统一返回 ErrClosed）。
func (c *Client) ensureOpen() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.isClosed {
		return ErrClosed
	}
	return nil
}

// startForward 登记转发并启动 acceptLoop；失败时回滚 listener。
// makeHandler 在 Forward 构造后调用，以便闭包捕获 f。
func (c *Client) startForward(
	ctx context.Context,
	ln net.Listener,
	label string,
	makeHandler func(*Forward) func(context.Context, net.Conn),
) (*Forward, error) {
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
	go f.acceptLoop(runCtx, label, makeHandler(f))
	return f, nil
}

func (c *Client) track(f *Forward) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.isClosed {
		return ErrClosed
	}
	c.forwards[f] = struct{}{}
	return nil
}

func (c *Client) untrack(f *Forward) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.forwards, f)
}

// noCopy 嵌入后禁止值拷贝；go vet copylocks 会识别 Lock/Unlock。
// 参见 https://pkg.go.dev/sync#noCopy
type noCopy struct{}

func (*noCopy) Lock()   {}
func (*noCopy) Unlock() {}
