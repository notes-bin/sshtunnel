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
// 每种转发（-L / -R / -D）都返回同一类型，差异仅在 listener 来源与 onConn 处理函数。
// 含 sync.Once / 原子状态，禁止值拷贝；请始终以指针使用。
//
// Close 停止 Accept 并等待 accept 循环退出，但不强制打断已在 bridge 中的连接；
// 那些连接在对端关闭或 Client.Close（关闭底层 SSH）时结束。
type Forward struct {
	noCopy noCopy

	client *Client      // 所属会话；用于拨号、日志与 untrack
	ln     net.Listener // 本侧或远端 listener
	addr   net.Addr     // 启动时缓存，避免关闭后 Addr() 失效

	cancel context.CancelFunc // 取消 acceptLoop 的 runCtx
	done   chan struct{}      // acceptLoop 退出时关闭，供 shutdown 等待

	closeOnce   sync.Once   // 保证 shutdown 逻辑只执行一次
	lnCloseOnce sync.Once   // shutdown 与 AfterFunc 共用，保证 listener 只关一次
	closeErr    error       // 关闭 listener 时的首个非预期错误
	isClosed    atomic.Bool // Accept 失败日志判定：已关闭则视为预期退出
}

// Addr 返回本侧 listener 地址。
// -L / -D 为本地监听地址；-R 为远端监听地址。
func (f *Forward) Addr() net.Addr {
	return f.addr
}

// Close 停止 Accept；可重复调用，内部委托给 shutdown。
func (f *Forward) Close() error {
	return f.shutdown()
}

// shutdown 为 Close 与 Client.Close 的共享实现（幂等）。
//
// 顺序：标记已关闭 → cancel runCtx → 关闭 listener（打断阻塞 Accept）→
// 等待 acceptLoop 退出 → 从 Client 注销。listener 关闭错误记入 closeErr。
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

// closeListener 关闭底层 listener；与 acceptLoop 中 AfterFunc 共用 lnCloseOnce，
// 避免双重 Close 竞态。net.ErrClosed 视为已关闭，不记入 closeErr。
func (f *Forward) closeListener() {
	f.lnCloseOnce.Do(func() {
		if err := f.ln.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			f.closeErr = fmt.Errorf("sshtunnel: close listener: %w", err)
		}
	})
}

// isUnexpectedAcceptFailure 判断 Accept 错误是否应记日志。
// 已 Close 或 ctx 已取消时，Accept 失败属于预期退出路径。
func (f *Forward) isUnexpectedAcceptFailure(ctx context.Context) bool {
	return !f.isClosed.Load() && ctx.Err() == nil
}

// acceptLoop 统一 Accept 循环；label 仅用于意外错误日志（如 "local"/"remote"/"socks"）。
//
// 每条接受的连接无界 go onConn（onConn 内再 bridge 两侧 Copy）；v1 不限流，
// 调用方应控制暴露面。ctx 取消时 AfterFunc 关闭 listener，使阻塞的 Accept 返回。
// defer stop() 保证循环异常退出时注销 AfterFunc，避免父 ctx 长期存活导致登记泄漏。
func (f *Forward) acceptLoop(ctx context.Context, label string, onConn func(context.Context, net.Conn)) {
	defer close(f.done)
	stop := context.AfterFunc(ctx, func() { f.closeListener() })
	defer stop()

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

// closeWriter 描述支持半关闭写端的连接（如 *net.TCPConn、SSH channel）。
// bridge 在一侧 Copy 结束后优先 CloseWrite，让对端读到 EOF，同时另一侧仍可写完缓冲。
type closeWriter interface {
	CloseWrite() error
}

// closeWrite 尽量半关闭写端；不支持时退化为全量 Close。
func closeWrite(c io.Closer) {
	if cw, ok := c.(closeWriter); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = c.Close()
}

// bridge 在 a、b 之间做双向 io.Copy，直到两侧都结束。
//
// 一侧 Copy 返回后对该方向 CloseWrite（半关闭），让对端感知 EOF；
// 两侧都结束后 defer 再全量 Close，释放资源。使用 WaitGroup.Go 跟踪两个方向。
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

// logCopyErr 记录非预期的 Copy 错误。
// 对端关闭引起的 net.ErrClosed / io.ErrClosedPipe 属于正常收尾，忽略不记。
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
// 生命周期绑定 ctx：取消后停止 Accept；调用方亦可 Close 或依赖 Client.Close。
//
// Listen 前后各调用一次 ensureOpen，缩小与 Client.Close 的 TOCTOU（检查时间与使用时间）
// 窗口，并保证关闭后统一返回 ErrClosed。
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
	// Listen 成功后到 track 之间 Client 可能已 Close；再次确认并在失败时关掉 ln。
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

// handleLocalConn 处理 -L 的单条入站连接：经 SSH 拨 remoteAddr，再与本地连接 bridge。
// 拨号失败时关闭本地连接并记日志；成功则阻塞在 bridge 直至两侧结束。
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
// 需跳板机允许远端转发（AllowTcpForwarding 等）。remoteAddr 为 0.0.0.0/:: 且
// GatewayPorts 放开时，可能对外暴露本机服务。生命周期绑定 ctx。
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

	// 在 SSH 服务端打开远程 listener（tcpip-forward）。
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

// handleRemoteConn 处理 -R 的单条远端入站连接：本机拨 localAddr，再与远端连接 bridge。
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
