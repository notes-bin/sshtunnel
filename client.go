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

// 可识别错误。
var (
	ErrClosed    = errors.New("sshtunnel: client closed")
	ErrNoAuth    = errors.New("sshtunnel: no authentication method configured")
	ErrNoHostKey = errors.New("sshtunnel: host key verification not configured")
)

// Client 表示一条可挂载多条转发的 SSH 会话。
// 含互斥锁，禁止值拷贝；请始终以指针使用。
type Client struct {
	noCopy noCopy

	ssh    *ssh.Client
	logger Logger

	mu       sync.Mutex
	forwards map[*Forward]struct{}
	closed   bool
}

// Dial 建立 SSH 会话。addr 形如 "host:22" 或 "user@host:22"。
func Dial(ctx context.Context, addr string, opts ...Option) (*Client, error) {
	cfg := defaultDialConfig()
	for _, opt := range opts {
		if err := opt(cfg); err != nil {
			return nil, err
		}
	}
	if len(cfg.auths) == 0 {
		return nil, ErrNoAuth
	}
	if !cfg.hostKeySet || cfg.hostKeyCallback == nil {
		return nil, ErrNoHostKey
	}

	ep, err := parseEndpoint(addr)
	if err != nil {
		return nil, err
	}
	if ep.Port == 0 {
		ep.Port = 22
	}
	user := ep.User
	if cfg.userSet {
		user = cfg.user
	}
	if user == "" {
		return nil, fmt.Errorf("sshtunnel: ssh user is required (use user@host or WithUser)")
	}

	sshCfg := &ssh.ClientConfig{
		User:            user,
		Auth:            cfg.auths,
		HostKeyCallback: cfg.hostKeyCallback,
		Timeout:         cfg.dialTimeout,
	}

	dialer := &net.Dialer{Timeout: cfg.dialTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", ep.addr())
	if err != nil {
		return nil, fmt.Errorf("sshtunnel: dial %s: %w", ep.addr(), err)
	}

	// 将剩余超时应用到 SSH 握手
	deadline := time.Now().Add(cfg.dialTimeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)

	sshConn, chans, reqs, err := ssh.NewClientConn(conn, ep.addr(), sshCfg)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("sshtunnel: ssh handshake: %w", err)
	}
	_ = conn.SetDeadline(time.Time{}) // 清除 deadline

	sshClient := ssh.NewClient(sshConn, chans, reqs)
	return &Client{
		ssh:      sshClient,
		logger:   cfg.logger,
		forwards: make(map[*Forward]struct{}),
	}, nil
}

// Close 关闭所有转发并断开 SSH；可重复调用。
func (c *Client) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	forwards := make([]*Forward, 0, len(c.forwards))
	for f := range c.forwards {
		forwards = append(forwards, f)
	}
	c.forwards = nil
	c.mu.Unlock()

	errs := []error{}
	for _, f := range forwards {
		if err := f.closeLocked(); err != nil {
			errs = append(errs, err)
		}
	}
	if err := c.ssh.Close(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func (c *Client) track(f *Forward) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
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

func (c *Client) ensureOpen() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return ErrClosed
	}
	return nil
}
