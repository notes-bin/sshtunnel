package sshtunnel

import (
	"fmt"
	"os"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// Option 配置 Dial；采用功能选项（functional options）模式。
// 校验失败时返回 error，由 Dial 直接向上抛出，不 panic。
type Option func(*dialConfig) error

// dialConfig 为 Dial 的内部配置，仅通过 Option 填充。
//
// hasUser / hasHostKey 用于区分「未设置」与「设置为空/零值」：
// 例如 WithUser 必须非空；host key 必须显式配置，禁止静默忽略。
type dialConfig struct {
	user            string
	hasUser         bool
	auths           []ssh.AuthMethod // 可叠加多种认证，由 SSH 按序尝试
	hostKeyCallback ssh.HostKeyCallback
	hasHostKey      bool
	logger          Logger
	dialTimeout     time.Duration
}

// defaultDialConfig 返回 Dial 的默认配置：静默日志、30s 拨号超时、无认证/无 host key。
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
		c.hasUser = true
		return nil
	}
}

// WithPassword 使用密码认证；可与密钥等方式叠加。
func WithPassword(password string) Option {
	return func(c *dialConfig) error {
		c.auths = append(c.auths, ssh.Password(password))
		return nil
	}
}

// WithPrivateKey 使用内存中的私钥 PEM；passphrase 非空时用于解密加密私钥。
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
// path 为空或读文件失败时返回 error。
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

// WithAgent 通过环境变量 SSH_AUTH_SOCK 连接 ssh-agent 做公钥认证。
// sock 未设置或无法 dial 时返回 error（在 Dial 时暴露，而非运行中途失败）。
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
// 文件不存在或格式无效时返回 error。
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
		c.hasHostKey = true
		return nil
	}
}

// WithHostKeyCallback 设置自定义主机密钥回调（例如固定密钥比对、TOFU 策略）。
// cb 不能为 nil。
func WithHostKeyCallback(cb ssh.HostKeyCallback) Option {
	return func(c *dialConfig) error {
		if cb == nil {
			return fmt.Errorf("sshtunnel: host key callback cannot be nil")
		}
		c.hostKeyCallback = cb
		c.hasHostKey = true
		return nil
	}
}

// WithInsecureIgnoreHostKey 跳过主机密钥校验。
//
// 不安全：易受中间人（MITM）攻击。仅用于测试或明确接受风险的场景。
// 该选项会满足 Dial 对「已配置 host key」的检查，但并不提供真实校验。
func WithInsecureIgnoreHostKey() Option {
	return func(c *dialConfig) error {
		c.hostKeyCallback = ssh.InsecureIgnoreHostKey() //nolint:gosec // 显式危险选项
		c.hasHostKey = true
		return nil
	}
}

// WithLogger 注入日志实现；nil 表示静默（discardLogger）。
// 转发 Accept/拨号失败等诊断信息会经此输出，默认不影响业务路径。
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

// WithDialTimeout 设置 TCP 拨号、SSH 握手以及转发侧 dial 的超时；必须为正。
// 默认 30s。超时同时受调用方 ctx deadline 约束（取较早者）。
func WithDialTimeout(d time.Duration) Option {
	return func(c *dialConfig) error {
		if d <= 0 {
			return fmt.Errorf("sshtunnel: dial timeout must be positive")
		}
		c.dialTimeout = d
		return nil
	}
}
