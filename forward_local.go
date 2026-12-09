package sshtunnel

import (
	"context"
	"fmt"
	"net"
)

// ForwardLocal 在 localAddr 监听，将连接经 SSH 转到 remoteAddr（等价 ssh -L）。
//
// 数据路径：本机客户端 → local listener → SSH direct-tcpip → 远端 remoteAddr。
// localAddr 端口为 0 时由系统分配，可通过 Forward.Addr 读取实际地址。
//
// 安全：绑定非回环地址会使本机入口对局域网/公网可达，请按最小暴露原则选择监听地址。
//
// 生命周期绑定 ctx：ctx 取消后停止 Accept；Close 也会取消派生上下文。
// 返回前已启动后台 accept 循环；调用方负责 Close 或依赖 Client.Close。
func (c *Client) ForwardLocal(ctx context.Context, localAddr, remoteAddr string) (*Forward, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := c.ensureOpen(); err != nil {
		return nil, err
	}
	if localAddr == "" || remoteAddr == "" {
		return nil, fmt.Errorf("sshtunnel: local and remote addresses are required")
	}

	ln, err := net.Listen("tcp", localAddr)
	if err != nil {
		return nil, fmt.Errorf("sshtunnel: listen %s: %w", localAddr, err)
	}

	runCtx, cancel := context.WithCancel(ctx)
	f := &Forward{
		client: c,
		ln:     ln,
		addr:   ln.Addr(),
		cancel: cancel,
		done:   make(chan struct{}),
	}
	if err := c.track(f); err != nil {
		cancel()
		_ = ln.Close()
		return nil, err
	}

	go f.serveLocal(runCtx, remoteAddr)
	return f, nil
}

// serveLocal 循环 Accept 本地连接；ctx 取消或 listener 关闭后退出并 close(done)。
func (f *Forward) serveLocal(ctx context.Context, remoteAddr string) {
	defer close(f.done)
	closeListenerOnDone(ctx, f)

	for {
		localConn, err := f.ln.Accept()
		if err != nil {
			if f.acceptFailedUnexpected(ctx) {
				f.client.logger.Printf("sshtunnel: local accept: %v", err)
			}
			return
		}
		go f.handleLocalConn(ctx, localConn, remoteAddr)
	}
}

// handleLocalConn 经 SSH 拨远端目标，成功后 bridge；拨号失败只关闭本侧连接。
func (f *Forward) handleLocalConn(ctx context.Context, localConn net.Conn, remoteAddr string) {
	dialCtx, cancel := f.client.withDialTimeout(ctx)
	defer cancel()
	remoteConn, err := f.client.ssh.DialContext(dialCtx, "tcp", remoteAddr)
	if err != nil {
		f.client.logger.Printf("sshtunnel: dial remote %s: %v", remoteAddr, err)
		_ = localConn.Close()
		return
	}
	bridge(f.client.logger, localConn, remoteConn)
}
