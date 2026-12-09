package sshtunnel

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
)

// Forward 表示一条正在运行的端口转发或 SOCKS 监听。
// 含 sync.Once / 状态，禁止值拷贝；请始终以指针使用。
type Forward struct {
	noCopy noCopy

	client *Client
	ln     net.Listener
	addr   net.Addr

	cancel context.CancelFunc
	done   chan struct{}

	closeOnce sync.Once
	closeErr  error
	closed    atomic.Bool
}

// Addr 返回本侧 listener 地址（-L/-D 为本地；-R 为远端监听地址）。
func (f *Forward) Addr() net.Addr {
	if f.addr != nil {
		return f.addr
	}
	if f.ln != nil {
		return f.ln.Addr()
	}
	return nil
}

// Close 停止转发；可重复调用。
func (f *Forward) Close() error {
	return f.closeLocked()
}

func (f *Forward) closeLocked() error {
	f.closeOnce.Do(func() {
		f.closed.Store(true)
		if f.cancel != nil {
			f.cancel()
		}
		if f.ln != nil {
			f.closeErr = f.ln.Close()
		}
		if f.done != nil {
			<-f.done
		}
		if f.client != nil {
			f.client.untrack(f)
		}
	})
	return f.closeErr
}

// bridge 双向拷贝并在结束时关闭两端。
func bridge(logger Logger, a, b io.ReadWriteCloser) {
	defer func() { _ = a.Close() }()
	defer func() { _ = b.Close() }()

	var wg sync.WaitGroup
	wg.Go(func() {
		_, err := io.Copy(a, b)
		if err != nil && logger != nil {
			logger.Printf("sshtunnel: copy error: %v", err)
		}
		_ = a.Close()
	})
	wg.Go(func() {
		_, err := io.Copy(b, a)
		if err != nil && logger != nil {
			logger.Printf("sshtunnel: copy error: %v", err)
		}
		_ = b.Close()
	})
	wg.Wait()
}
