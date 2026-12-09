package sshtunnel

import (
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// Option 配置 Dial；校验失败时返回 error，由 Dial 向上抛出。
type Option func(*dialConfig) error

// authSlot 表示一项认证：已就绪的 method，或待 Dial 时按 ctx 连接的 agent。
type authSlot struct {
	method  ssh.AuthMethod
	isAgent bool
}

// dialConfig 为 Dial 的内部配置。
// hasUser 区分「未设置」与 WithUser 覆盖；host key 以 hostKeyCallback != nil 为准。
// closers 在握手结束后由 Dial 关闭（如 ssh-agent 连接）。
type dialConfig struct {
	user            string
	hasUser         bool
	authSlots       []authSlot
	hostKeyCallback ssh.HostKeyCallback
	insecureHostKey bool // true 表示当前回调来自 WithInsecureIgnoreHostKey
	logger          Logger
	dialTimeout     time.Duration
	closers         []io.Closer
}

func defaultDialConfig() *dialConfig {
	return &dialConfig{
		authSlots:   []authSlot{},
		closers:     []io.Closer{},
		logger:      discardLogger{},
		dialTimeout: 30 * time.Second,
	}
}

// WithUser 设置 SSH 用户名；覆盖 addr 中解析出的 user。
func WithUser(user string) Option {
	return func(c *dialConfig) error {
		if user == "" {
			return errors.New("sshtunnel: user cannot be empty")
		}
		c.user = user
		c.hasUser = true
		return nil
	}
}

// WithPassword 使用密码认证。
func WithPassword(password string) Option {
	return func(c *dialConfig) error {
		if password == "" {
			return errors.New("sshtunnel: password cannot be empty")
		}
		c.authSlots = append(c.authSlots, authSlot{method: ssh.Password(password)})
		return nil
	}
}

// WithPrivateKey 使用内存中的私钥 PEM；passphrase 非空时用于解密。
func WithPrivateKey(pemBytes []byte, passphrase string) Option {
	return func(c *dialConfig) error {
		method, err := privateKeyAuth(pemBytes, passphrase)
		if err != nil {
			return err
		}
		c.authSlots = append(c.authSlots, authSlot{method: method})
		return nil
	}
}

// WithPrivateKeyPath 从文件加载私钥；passphrase 非空时用于解密。
func WithPrivateKeyPath(path, passphrase string) Option {
	return func(c *dialConfig) error {
		if path == "" {
			return errors.New("sshtunnel: private key path cannot be empty")
		}
		pemBytes, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("sshtunnel: read private key: %w", err)
		}
		method, err := privateKeyAuth(pemBytes, passphrase)
		if err != nil {
			return err
		}
		c.authSlots = append(c.authSlots, authSlot{method: method})
		return nil
	}
}

// WithAgent 通过 SSH_AUTH_SOCK 使用 ssh-agent。
// 真正拨号在 Dial 内用同一 ctx 完成；agent 连接由 Dial 在握手结束后关闭。
func WithAgent() Option {
	return func(c *dialConfig) error {
		c.authSlots = append(c.authSlots, authSlot{isAgent: true})
		return nil
	}
}

// WithKnownHosts 使用 OpenSSH known_hosts 文件校验主机密钥。
// 可覆盖先前的 WithInsecureIgnoreHostKey（安全升级）。
func WithKnownHosts(path string) Option {
	return func(c *dialConfig) error {
		if path == "" {
			return errors.New("sshtunnel: known_hosts path cannot be empty")
		}
		cb, err := knownhosts.New(path)
		if err != nil {
			return fmt.Errorf("sshtunnel: known_hosts: %w", err)
		}
		c.hostKeyCallback = cb
		c.insecureHostKey = false
		return nil
	}
}

// WithHostKeyCallback 设置自定义主机密钥回调；cb 不能为 nil。
// 可覆盖先前的 WithInsecureIgnoreHostKey（安全升级）。
func WithHostKeyCallback(cb ssh.HostKeyCallback) Option {
	return func(c *dialConfig) error {
		if cb == nil {
			return errors.New("sshtunnel: host key callback cannot be nil")
		}
		c.hostKeyCallback = cb
		c.insecureHostKey = false
		return nil
	}
}

// WithInsecureIgnoreHostKey 跳过主机密钥校验（不安全，仅测试或明确接受风险时使用）。
// 若已配置严格 host key 校验则拒绝，避免后写 Option 静默关闭 MITM 防护。
func WithInsecureIgnoreHostKey() Option {
	return func(c *dialConfig) error {
		if c.hostKeyCallback != nil && !c.insecureHostKey {
			return errors.New("sshtunnel: cannot ignore host key after verification is configured")
		}
		c.hostKeyCallback = ssh.InsecureIgnoreHostKey() //nolint:gosec // 显式危险选项
		c.insecureHostKey = true
		return nil
	}
}

// WithLogger 注入日志实现；nil 表示静默。
func WithLogger(logger Logger) Option {
	return func(c *dialConfig) error {
		if logger == nil {
			c.logger = discardLogger{}
			return nil
		}
		c.logger = logger
		return nil
	}
}

// WithDialTimeout 设置 TCP/SSH 握手及转发 dial 超时；必须为正，默认 30s。
func WithDialTimeout(d time.Duration) Option {
	return func(c *dialConfig) error {
		if d <= 0 {
			return errors.New("sshtunnel: dial timeout must be positive")
		}
		c.dialTimeout = d
		return nil
	}
}

// Logger 为可选诊断日志接口；默认静默。
//
// 实现必须并发安全：Accept、拨号失败与 bridge 两侧 Copy 可能同时 Printf。
// 标准库 log.Logger 满足该要求；自定义实现请自行加锁。
type Logger interface {
	Printf(format string, args ...any)
}

// discardLogger 丢弃所有日志。
type discardLogger struct{}

func (discardLogger) Printf(string, ...any) {}
