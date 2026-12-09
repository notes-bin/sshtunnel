package sshtunnel

import (
	"fmt"
	"os"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// Option 配置 Dial；校验失败时返回 error。
type Option func(*dialConfig) error

// dialConfig 为 Dial 的内部配置。
type dialConfig struct {
	user            string
	userSet         bool
	auths           []ssh.AuthMethod
	hostKeyCallback ssh.HostKeyCallback
	hostKeySet      bool
	logger          Logger
	dialTimeout     time.Duration
}

func defaultDialConfig() *dialConfig {
	return &dialConfig{
		auths:       []ssh.AuthMethod{},
		logger:      discardLogger{},
		dialTimeout: 30 * time.Second,
	}
}

// WithUser 设置 SSH 用户名；覆盖 addr 中解析出的 user。
func WithUser(user string) Option {
	return func(c *dialConfig) error {
		if user == "" {
			return fmt.Errorf("sshtunnel: user cannot be empty")
		}
		c.user = user
		c.userSet = true
		return nil
	}
}

// WithPassword 使用密码认证。
func WithPassword(password string) Option {
	return func(c *dialConfig) error {
		c.auths = append(c.auths, ssh.Password(password))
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
		c.auths = append(c.auths, method)
		return nil
	}
}

// WithPrivateKeyPath 从文件加载私钥；passphrase 非空时用于解密。
func WithPrivateKeyPath(path, passphrase string) Option {
	return func(c *dialConfig) error {
		if path == "" {
			return fmt.Errorf("sshtunnel: private key path cannot be empty")
		}
		pemBytes, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("sshtunnel: read private key: %w", err)
		}
		method, err := privateKeyAuth(pemBytes, passphrase)
		if err != nil {
			return err
		}
		c.auths = append(c.auths, method)
		return nil
	}
}

// WithAgent 通过 SSH_AUTH_SOCK 使用 ssh-agent。
func WithAgent() Option {
	return func(c *dialConfig) error {
		method, err := agentAuth()
		if err != nil {
			return err
		}
		c.auths = append(c.auths, method)
		return nil
	}
}

// WithKnownHosts 使用 OpenSSH known_hosts 文件校验主机密钥。
func WithKnownHosts(path string) Option {
	return func(c *dialConfig) error {
		if path == "" {
			return fmt.Errorf("sshtunnel: known_hosts path cannot be empty")
		}
		cb, err := knownhosts.New(path)
		if err != nil {
			return fmt.Errorf("sshtunnel: known_hosts: %w", err)
		}
		c.hostKeyCallback = cb
		c.hostKeySet = true
		return nil
	}
}

// WithHostKeyCallback 设置自定义主机密钥回调。
func WithHostKeyCallback(cb ssh.HostKeyCallback) Option {
	return func(c *dialConfig) error {
		if cb == nil {
			return fmt.Errorf("sshtunnel: host key callback cannot be nil")
		}
		c.hostKeyCallback = cb
		c.hostKeySet = true
		return nil
	}
}

// WithInsecureIgnoreHostKey 跳过主机密钥校验（不安全，仅用于测试或明确接受风险的场景）。
func WithInsecureIgnoreHostKey() Option {
	return func(c *dialConfig) error {
		c.hostKeyCallback = ssh.InsecureIgnoreHostKey() //nolint:gosec // 显式危险选项
		c.hostKeySet = true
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

// WithDialTimeout 设置 TCP/SSH 握手超时；必须为正。
func WithDialTimeout(d time.Duration) Option {
	return func(c *dialConfig) error {
		if d <= 0 {
			return fmt.Errorf("sshtunnel: dial timeout must be positive")
		}
		c.dialTimeout = d
		return nil
	}
}
