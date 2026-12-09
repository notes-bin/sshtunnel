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

// 可识别的哨兵错误（sentinel errors），便于调用方用 errors.Is 判断失败原因，
// 而不依赖脆弱的错误字符串匹配。
var (
	// ErrClosed 表示 Client 已关闭，不能再挂载新的转发。
	ErrClosed = errors.New("sshtunnel: client closed")
	// ErrNoAuth 表示 Dial 时未配置任何认证方式。
	ErrNoAuth = errors.New("sshtunnel: no authentication method configured")
	// ErrNoHostKey 表示 Dial 时未配置主机密钥（host key）校验。
	ErrNoHostKey = errors.New("sshtunnel: host key verification not configured")
	// ErrNoUser 表示 Dial 时未提供 SSH 用户名（addr 无 user 且未调用 WithUser）。
	ErrNoUser = errors.New("sshtunnel: ssh user is required")
	// ErrNoAgentSock 表示 WithAgent 时环境变量 SSH_AUTH_SOCK 为空。
	ErrNoAgentSock = errors.New("sshtunnel: ssh_auth_sock is empty")
)

// Client 表示一条可挂载多条转发的 SSH 会话。
//
// 典型生命周期：
//  1. Dial 建立底层 TCP + SSH 握手，得到 *Client；
//  2. 多次调用 ForwardLocal / ForwardRemote / ForwardDynamic 挂载转发；
//  3. Close 关闭全部转发并断开 SSH（可重复调用，幂等）。
//
// 含互斥锁与可变状态，禁止值拷贝；请始终以指针使用（经 Dial 构造，零值不可用）。
type Client struct {
	noCopy noCopy // 嵌入后禁止值拷贝；go vet copylocks 会识别

	ssh         *ssh.Client   // 底层 SSH 客户端，转发经其 Dial/Listen
	logger      Logger        // 诊断日志；默认 discardLogger
	dialTimeout time.Duration // TCP/SSH 握手及转发侧拨号超时

	mu       sync.Mutex            // 保护 forwards 与 isClosed
	forwards map[*Forward]struct{} // 当前已登记的转发集合
	isClosed bool                  // true 后拒绝新转发，Close 可重复进入
}

// Dial 建立 SSH 会话。
//
// addr 形如 "host:22" 或 "user@host:22"；未写端口默认 22，显式端口 0 非法。
// 须通过 Option 配置至少一种认证与 host key 校验，否则分别返回 ErrNoAuth / ErrNoHostKey。
//
// 控制流概要：
//  1. 应用 Option，校验认证与 host key；
//  2. 延迟解析的 agent 槽位在此用同一 ctx 连接，连接加入 closers，握手后再关；
//  3. 解析端点、确定用户名与 TCP 地址；
//  4. DialContext 建 TCP，再设 deadline + AfterFunc，使 ctx 取消能打断阻塞握手；
//  5. NewClientConn 完成后清 deadline；若 AfterFunc 已触发则丢弃僵尸连接。
//
// ctx 取消会中止拨号与握手。握手超时由 Dialer.Timeout、SetDeadline 与 ctx 共同保证
// （故意不用 ClientConfig.Timeout，以便与 dialTimeout / ctx.Deadline 统一）。
func Dial(ctx context.Context, addr string, opts ...Option) (*Client, error) {
	// 入口即失败：避免无谓解析 Option / 打开 agent。
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cfg := defaultDialConfig()
	for _, opt := range opts {
		if err := opt(cfg); err != nil {
			return nil, err
		}
	}
	// ssh-agent 等资源须活过握手中的 Sign（PublicKeysCallback 先取 Signers 再签名），
	// 结束后再关；无论成功失败都执行。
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

	// 将内部 authSlot 展开为 x/crypto 的 AuthMethod；agent 槽位此时才真正拨号。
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
	// 显式 :0 与「未写端口」不同：后者默认 22，前者视为非法。
	if ep.hasPort && ep.port == 0 {
		return nil, fmt.Errorf("sshtunnel: invalid port 0 in %q", addr)
	}
	if !ep.hasPort {
		ep.port = 22
	}
	user := ep.user
	if cfg.hasUser {
		user = cfg.user // WithUser 覆盖 addr 中的 user
	}
	if user == "" {
		return nil, ErrNoUser
	}

	// 默认仅协商 SupportedAlgorithms，排除 x/crypto 标为 insecure 的算法
	// （例如基于 SHA-1 的 ssh-rsa），缩小弱算法面。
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

	// Dial 成功后到 SetDeadline 之间可能已取消；尽早关掉半开连接。
	if err := ctx.Err(); err != nil {
		_ = conn.Close()
		return nil, err
	}

	// 握手阶段读写共用 deadline：取 dialTimeout 与 ctx.Deadline 中较早者。
	if err := conn.SetDeadline(connDeadline(ctx, cfg.dialTimeout)); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("sshtunnel: set deadline: %w", err)
	}

	// AfterFunc：ctx 取消时 Close 底层 conn，打断可能阻塞的 NewClientConn。
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	sshConn, chans, reqs, err := ssh.NewClientConn(conn, tcpAddr, sshCfg)
	if err != nil {
		_ = conn.Close()
		// 优先返回 ctx 错误，便于调用方区分「取消」与「握手失败」。
		if cerr := ctx.Err(); cerr != nil {
			return nil, cerr
		}
		return nil, fmt.Errorf("sshtunnel: ssh handshake: %w", err)
	}
	// 握手完成后必须清除 deadline，否则后续会话读写会继承握手截止时间。
	if err := conn.SetDeadline(time.Time{}); err != nil {
		_ = sshConn.Close()
		return nil, fmt.Errorf("sshtunnel: clear deadline: %w", err)
	}

	// stop() 返回 false 表示 AfterFunc 已执行：底层 conn 可能已被关掉，
	// 不能把半死的 sshConn 包装成可用 Client。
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

// Close 关闭所有已登记转发并断开 SSH；可重复调用，第二次起直接返回 nil。
//
// 实现要点：先在锁内标记关闭并取出 forwards 快照，再在锁外逐个 shutdown，
// 避免与 Forward.untrack / 新 track 互相死锁；最后关闭底层 ssh.Client。
// 多个错误用 errors.Join 合并返回。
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

// withDialTimeout 为转发侧拨号套上 dialTimeout，并与父 ctx 的截止时间取较早者。
// 调用方必须 defer 返回的 CancelFunc，以免泄漏计时器。
func (c *Client) withDialTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, c.dialTimeout)
}

// connDeadline 计算用于 net.Conn.SetDeadline 的绝对时间：
// now+timeout 与 ctx.Deadline() 中较早者。无 ctx deadline 时仅用 timeout。
func connDeadline(ctx context.Context, timeout time.Duration) time.Time {
	deadline := time.Now().Add(timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		return dl
	}
	return deadline
}

// ensureOpen 在 Listen / 登记前检查 Client 是否仍可用。
// -L / -R / -D 统一经此路径返回 ErrClosed，保证错误语义一致。
func (c *Client) ensureOpen() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.isClosed {
		return ErrClosed
	}
	return nil
}

// startForward 登记转发并启动 acceptLoop；失败时回滚 listener 与 cancel。
//
// makeHandler 在 Forward 构造后调用，以便闭包捕获 *Forward（处理函数需要 logger、
// client.ssh 等）。返回的 *Forward 已在 accept 循环中运行。
func (c *Client) startForward(
	ctx context.Context,
	ln net.Listener,
	label string,
	makeHandler func(*Forward) func(context.Context, net.Conn),
) (*Forward, error) {
	// runCtx 独立于调用方 ctx：Forward.Close / Client.Close 通过 cancel 停止 Accept，
	// 而调用方 ctx 取消同样会停止接受新连接。
	runCtx, cancel := context.WithCancel(ctx)
	f := &Forward{
		client: c,
		ln:     ln,
		addr:   ln.Addr(), // 启动时缓存，避免关闭后 Addr() 失效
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

// track 将转发登记到 Client；若 Client 已关闭则返回 ErrClosed。
// 与 ensureOpen 配合：Listen 成功后到 track 之间仍可能被 Close，需再次检查。
func (c *Client) track(f *Forward) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.isClosed {
		return ErrClosed
	}
	c.forwards[f] = struct{}{}
	return nil
}

// untrack 在转发 shutdown 完成后从集合移除；Close 已清空 map 时删除为无操作。
func (c *Client) untrack(f *Forward) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.forwards, f)
}

// noCopy 嵌入后禁止值拷贝；go vet 的 copylocks 检查会识别 Lock/Unlock。
// 参见 https://pkg.go.dev/sync#noCopy
type noCopy struct{}

// Lock 供 go vet 识别，运行时无实际加锁语义。
func (*noCopy) Lock() {}

// Unlock 供 go vet 识别，运行时无实际解锁语义。
func (*noCopy) Unlock() {}
