package sshtunnel

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
)

// Forward 表示一条正在运行的端口转发或 SOCKS 监听。
//
// 每种转发（-L / -R / -D）都返回同一类型：持有本侧 net.Listener、派生 ctx 的
// cancel，以及 accept 循环结束信号 done。含 sync.Once / 原子状态，禁止值拷贝；
// 请始终以指针使用。
//
// Close 语义：停止 Accept 并等待 accept 循环退出，但不强制打断已在 bridge
// 中的连接；那些连接在对端关闭或 Client.Close（断开 SSH）时结束。
type Forward struct {
	noCopy noCopy

	client *Client
	ln     net.Listener // 本地或远端（ssh.Listen）listener
	addr   net.Addr     // 启动时缓存的监听地址，避免关闭后 Addr 失效

	cancel context.CancelFunc // 取消派生 ctx → AfterFunc 关闭 ln
	done   chan struct{}      // accept 循环退出时关闭

	closeOnce   sync.Once
	lnCloseOnce sync.Once // listener 只关一次（shutdown 与 AfterFunc 共享）
	closeErr    error
	isClosed    atomic.Bool // Accept 出错时区分「主动关闭」与「意外错误」以便打日志
}

// Addr 返回本侧 listener 地址。
// -L / -D：本地监听地址；-R：远端监听地址。优先返回启动时缓存的 addr。
func (f *Forward) Addr() net.Addr {
	if f.addr != nil {
		return f.addr
	}
	if f.ln != nil {
		return f.ln.Addr()
	}
	return nil
}

// Close 停止 Accept（取消 ctx 并关闭 listener）；可重复调用。
// 不强制打断已在 bridge 中的连接；它们会在对端关闭或 Client.Close 时结束。
func (f *Forward) Close() error {
	return f.shutdown()
}

// shutdown 为 Close 与 Client.Close 的共享实现，保证只执行一次。
// 顺序：标记关闭 → cancel → 关 listener（与 AfterFunc 共用 Once）→ 等 done → 注销。
func (f *Forward) shutdown() error {
	f.closeOnce.Do(func() {
		f.isClosed.Store(true)
		if f.cancel != nil {
			f.cancel()
		}
		f.closeListener()
		if f.done != nil {
			<-f.done
		}
		if f.client != nil {
			f.client.untrack(f)
		}
	})
	return f.closeErr
}

// closeListener 关闭 listener，可安全重复调用；忽略已关闭错误。
func (f *Forward) closeListener() {
	f.lnCloseOnce.Do(func() {
		if f.ln == nil {
			return
		}
		if err := f.ln.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			f.closeErr = err
		}
	})
}

// closeListenerOnDone 在 ctx 结束时关闭 listener，使阻塞中的 Accept 返回并退出循环。
func closeListenerOnDone(ctx context.Context, f *Forward) {
	context.AfterFunc(ctx, func() {
		f.closeListener()
	})
}

// acceptFailedUnexpected 判断 Accept 错误是否应记为故障日志。
// 主动 Close 或父 ctx 取消导致的 listener 关闭属预期停机。
func (f *Forward) acceptFailedUnexpected(ctx context.Context) bool {
	return !f.isClosed.Load() && ctx.Err() == nil
}

// closeWriter 支持半关闭写端（TCP / SSH channel 等）。
type closeWriter interface {
	CloseWrite() error
}

// closeWrite 优先半关闭写端，避免掐断对向仍在传输的数据；不支持则整连接关闭。
func closeWrite(c io.Closer) {
	if cw, ok := c.(closeWriter); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = c.Close()
}

// bridge 在两条连接间双向 io.Copy。
//
// 一侧 Copy 结束后 CloseWrite 写端（半关闭），促使对端读到 EOF；
// 两侧都结束后再全量 Close。单连接失败只记日志，不拖垮会话。
func bridge(logger Logger, a, b io.ReadWriteCloser) {
	defer func() { _ = a.Close() }()
	defer func() { _ = b.Close() }()

	var wg sync.WaitGroup
	wg.Go(func() {
		_, err := io.Copy(a, b)
		if err != nil && logger != nil {
			logger.Printf("sshtunnel: copy error: %v", err)
		}
		closeWrite(a)
	})
	wg.Go(func() {
		_, err := io.Copy(b, a)
		if err != nil && logger != nil {
			logger.Printf("sshtunnel: copy error: %v", err)
		}
		closeWrite(b)
	})
	wg.Wait()
}
