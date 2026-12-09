package sshtunnel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
)

// Forward 表示一条正在运行的端口转发或 SOCKS 监听。
//
// 每种转发（-L / -R / -D）都返回同一类型。含 sync.Once / 原子状态，禁止值拷贝；
// 请始终以指针使用。Close 停止 Accept 并等待 accept 循环退出，但不强制打断
// 已在 bridge 中的连接（对端关闭或 Client.Close 时结束）。
type Forward struct {
	noCopy noCopy

	client *Client
	ln     net.Listener
	addr   net.Addr // 启动时缓存，避免关闭后 Addr 失效

	cancel context.CancelFunc
	done   chan struct{}

	closeOnce   sync.Once
	lnCloseOnce sync.Once // shutdown 与 AfterFunc 共用，保证只关一次
	closeErr    error
	isClosed    atomic.Bool
}

// Addr 返回本侧 listener 地址（-L/-D 本地；-R 远端）。
func (f *Forward) Addr() net.Addr {
	return f.addr
}

// Close 停止 Accept；可重复调用。
func (f *Forward) Close() error {
	return f.shutdown()
}

// shutdown 为 Close 与 Client.Close 的共享实现。
func (f *Forward) shutdown() error {
	f.closeOnce.Do(func() {
		f.isClosed.Store(true)
		f.cancel()
		f.closeListener()
		<-f.done
		f.client.untrack(f)
	})
	return f.closeErr
}

func (f *Forward) closeListener() {
	f.lnCloseOnce.Do(func() {
		if err := f.ln.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			f.closeErr = fmt.Errorf("sshtunnel: close listener: %w", err)
		}
	})
}

func (f *Forward) isUnexpectedAcceptFailure(ctx context.Context) bool {
	return !f.isClosed.Load() && ctx.Err() == nil
}

// acceptLoop 统一 Accept 循环；label 仅用于意外错误日志。
// 每条连接无界 go onConn（再加 bridge 两侧 Copy）；v1 不限流，调用方应控制暴露面。
func (f *Forward) acceptLoop(ctx context.Context, label string, onConn func(context.Context, net.Conn)) {
	defer close(f.done)
	stop := context.AfterFunc(ctx, func() { f.closeListener() })
	defer stop() // Accept 异常退出时注销，避免父 ctx 长期存活导致登记泄漏

	for {
		conn, err := f.ln.Accept()
		if err != nil {
			if f.isUnexpectedAcceptFailure(ctx) {
				f.client.logger.Printf("sshtunnel: %s accept: %v", label, err)
			}
			return
		}
		go onConn(ctx, conn)
	}
}

type closeWriter interface {
	CloseWrite() error
}

func closeWrite(c io.Closer) {
	if cw, ok := c.(closeWriter); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = c.Close()
}

// bridge 双向 io.Copy：一侧结束后 CloseWrite，两侧结束后再全量 Close。
func bridge(logger Logger, a, b io.ReadWriteCloser) {
	defer func() { _ = a.Close() }()
	defer func() { _ = b.Close() }()

	var wg sync.WaitGroup
	wg.Go(func() {
		_, err := io.Copy(a, b)
		logCopyErr(logger, err)
		closeWrite(a)
	})
	wg.Go(func() {
		_, err := io.Copy(b, a)
		logCopyErr(logger, err)
		closeWrite(b)
	})
	wg.Wait()
}

// logCopyErr 记录非预期的 Copy 错误；对端关闭引起的连锁错误忽略。
func logCopyErr(logger Logger, err error) {
	if err == nil || logger == nil {
		return
	}
	if errors.Is(err, net.ErrClosed) || errors.Is(err, io.ErrClosedPipe) {
		return
	}
	logger.Printf("sshtunnel: copy error: %v", err)
}

// ForwardLocal 在 localAddr 监听，将连接经 SSH 转到 remoteAddr（等价 ssh -L）。
//
// localAddr 端口为 0 时由系统分配。绑定非回环地址会使入口对外可达。
// 生命周期绑定 ctx；调用方负责 Close 或依赖 Client.Close。
func (c *Client) ForwardLocal(ctx context.Context, localAddr, remoteAddr string) (*Forward, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := c.ensureOpen(); err != nil {
		return nil, err
	}
	if localAddr == "" || remoteAddr == "" {
		return nil, errors.New("sshtunnel: local and remote addresses are required")
	}

	ln, err := net.Listen("tcp", localAddr)
	if err != nil {
		return nil, fmt.Errorf("sshtunnel: listen %q: %w", localAddr, err)
	}
	// Listen 后再次确认，缩小与 Close 的 TOCTOU 窗口并统一 ErrClosed。
	if err := c.ensureOpen(); err != nil {
		_ = ln.Close()
		return nil, err
	}
	return c.startForward(ctx, ln, "local", func(f *Forward) func(context.Context, net.Conn) {
		return func(ctx context.Context, conn net.Conn) {
			f.handleLocalConn(ctx, conn, remoteAddr)
		}
	})
}

func (f *Forward) handleLocalConn(ctx context.Context, localConn net.Conn, remoteAddr string) {
	dialCtx, cancel := f.client.withDialTimeout(ctx)
	defer cancel()
	remoteConn, err := f.client.ssh.DialContext(dialCtx, "tcp", remoteAddr)
	if err != nil {
		f.client.logger.Printf("sshtunnel: dial remote %q: %v", remoteAddr, err)
		_ = localConn.Close()
		return
	}
	bridge(f.client.logger, localConn, remoteConn)
}

// ForwardRemote 在远端 remoteAddr 监听，将连接转到本机 localAddr（等价 ssh -R）。
//
// 需跳板机允许远端转发。remoteAddr 为 0.0.0.0/:: 且 GatewayPorts 放开时可能对外暴露本机服务。
// 生命周期绑定 ctx。
func (c *Client) ForwardRemote(ctx context.Context, remoteAddr, localAddr string) (*Forward, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := c.ensureOpen(); err != nil {
		return nil, err
	}
	if localAddr == "" || remoteAddr == "" {
		return nil, errors.New("sshtunnel: local and remote addresses are required")
	}

	ln, err := c.ssh.Listen("tcp", remoteAddr)
	if err != nil {
		return nil, fmt.Errorf("sshtunnel: remote listen %q: %w", remoteAddr, err)
	}
	if err := c.ensureOpen(); err != nil {
		_ = ln.Close()
		return nil, err
	}
	return c.startForward(ctx, ln, "remote", func(f *Forward) func(context.Context, net.Conn) {
		return func(ctx context.Context, conn net.Conn) {
			f.handleRemoteConn(ctx, conn, localAddr)
		}
	})
}

func (f *Forward) handleRemoteConn(ctx context.Context, remoteConn net.Conn, localAddr string) {
	dialCtx, cancel := f.client.withDialTimeout(ctx)
	defer cancel()
	var d net.Dialer
	localConn, err := d.DialContext(dialCtx, "tcp", localAddr)
	if err != nil {
		f.client.logger.Printf("sshtunnel: dial local %q: %v", localAddr, err)
		_ = remoteConn.Close()
		return
	}
	bridge(f.client.logger, remoteConn, localConn)
}
