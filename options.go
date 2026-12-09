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

// Option 配置 Dial；校验失败时返回 error，由 Dial 原样向上抛出。
// 多个 Option 按调用顺序依次作用于同一 *dialConfig。
type Option func(*dialConfig) error

// authSlot 表示一项认证配置。
//
// 普通方式在 Option 应用时已得到 ssh.AuthMethod；
// agent 仅占位（isAgent=true），真正连接 SSH_AUTH_SOCK 延迟到 Dial，
// 以便使用与握手相同的 ctx（取消 / 截止时间）。
type authSlot struct {
	method  ssh.AuthMethod // 非 agent 时有效
	isAgent bool           // true 表示待 Dial 时调用 agentAuth
}

// dialConfig 为 Dial 的内部可变配置，仅由 Option 与 Dial 读写。
//
// hasUser 区分「从未 WithUser」与「WithUser 覆盖 addr 中的 user」；
// host key 是否已配置以 hostKeyCallback != nil 为准；
// insecureHostKey 标记当前回调是否来自 WithInsecureIgnoreHostKey，
// 用于禁止「先严格校验、后 insecure」的静默降级。
// closers 在握手结束后由 Dial 关闭（例如 ssh-agent 的 unix 连接）。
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

// defaultDialConfig 返回 Dial 的默认配置：无认证、无 host key、静默日志、30s 超时。
func defaultDialConfig() *dialConfig {
	return &dialConfig{
		authSlots:   []authSlot{},
		closers:     []io.Closer{},
		logger:      discardLogger{},
		dialTimeout: 30 * time.Second,
	}
}

// WithUser 设置 SSH 用户名；覆盖 addr 中解析出的 user。
// 空字符串非法。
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
// 空密码非法，避免误配成「空口令尝试」。
func WithPassword(password string) Option {
	return func(c *dialConfig) error {
		if password == "" {
			return errors.New("sshtunnel: password cannot be empty")
		}
		c.authSlots = append(c.authSlots, authSlot{method: ssh.Password(password)})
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
		c.authSlots = append(c.authSlots, authSlot{method: method})
		return nil
	}
}

// WithPrivateKeyPath 从文件加载私钥；passphrase 非空时用于解密。
// 路径须由调用方展开（本库不解释 "~"）；空路径非法。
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

// WithAgent 通过环境变量 SSH_AUTH_SOCK 使用 ssh-agent。
//
// 本 Option 只登记 agent 槽位；真正拨号在 Dial 内用同一 ctx 完成。
// agent 连接由 Dial 在握手结束后关闭（须覆盖 Sign 阶段）。
func WithAgent() Option {
	return func(c *dialConfig) error {
		c.authSlots = append(c.authSlots, authSlot{isAgent: true})
		return nil
	}
}

// WithKnownHosts 使用 OpenSSH known_hosts 文件校验主机密钥。
// 可覆盖先前的 WithInsecureIgnoreHostKey（安全升级允许）。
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
// 可覆盖先前的 WithInsecureIgnoreHostKey（安全升级允许）。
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
//
// 若已配置严格 host key 校验（KnownHosts / 自定义回调），则拒绝本选项，
// 避免后写 Option 静默关闭中间人（MITM）防护。
// 重复调用 insecure、或先 insecure 再严格校验，行为分别允许 / 允许升级。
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

// WithLogger 注入日志实现；nil 表示静默（替换为 discardLogger）。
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
// 该超时会与调用方 ctx 的 Deadline 取较早者（见 connDeadline / withDialTimeout）。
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
// 实现必须并发安全：Accept、拨号失败与 bridge 两侧 io.Copy 可能同时 Printf。
// 标准库 log.Logger 满足该要求；自定义实现请自行加锁。
type Logger interface {
	Printf(format string, args ...any)
}

// discardLogger 丢弃所有日志，作为 Dial 未指定 WithLogger 时的默认实现。
type discardLogger struct{}

// Printf 实现 Logger，空操作。
func (discardLogger) Printf(string, ...any) {}
