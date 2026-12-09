package sshtunnel

import (
	"context"
	"fmt"
	"net"
)

// ForwardRemote 在远端 remoteAddr 监听，将连接转到本机 localAddr（等价 ssh -R）。
//
// 数据路径：远端客户端 → SSH 服务器上的 listener → 经 SSH 回到本库 →
// 本机 dial localAddr。要求跳板机 sshd 允许远端转发（如 GatewayPorts /
// AllowTcpForwarding 相关配置）。
//
// 安全：remoteAddr 为 0.0.0.0 / :: 且远端 GatewayPorts 放开时，可能对远端整网
// 暴露本机 localAddr 服务；默认应使用 127.0.0.1，仅在明确需要时对外绑定。
//
// 生命周期绑定 ctx：ctx 取消后停止 Accept；Close 也会取消派生上下文。
func (c *Client) ForwardRemote(ctx context.Context, remoteAddr, localAddr string) (*Forward, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := c.ensureOpen(); err != nil {
		return nil, err
	}
	if localAddr == "" || remoteAddr == "" {
		return nil, fmt.Errorf("sshtunnel: local and remote addresses are required")
	}

	// ssh.Client.Listen 向服务端请求 tcpip-forward，在远端打开 listener
	ln, err := c.ssh.Listen("tcp", remoteAddr)
	if err != nil {
		return nil, fmt.Errorf("sshtunnel: remote listen %s: %w", remoteAddr, err)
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

	go f.serveRemote(runCtx, localAddr)
	return f, nil
}

// serveRemote 循环 Accept 远端连接；ctx 取消或 listener 关闭后退出并 close(done)。
func (f *Forward) serveRemote(ctx context.Context, localAddr string) {
	defer close(f.done)
	closeListenerOnDone(ctx, f)

	for {
		remoteConn, err := f.ln.Accept()
		if err != nil {
			if f.acceptFailedUnexpected(ctx) {
				f.client.logger.Printf("sshtunnel: remote accept: %v", err)
			}
			return
		}
		go f.handleRemoteConn(ctx, remoteConn, localAddr)
	}
}

// handleRemoteConn 在本机 dial localAddr，成功后与远端连接 bridge。
func (f *Forward) handleRemoteConn(ctx context.Context, remoteConn net.Conn, localAddr string) {
	dialCtx, cancel := f.client.withDialTimeout(ctx)
	defer cancel()
	d := net.Dialer{Timeout: f.client.dialTimeout}
	localConn, err := d.DialContext(dialCtx, "tcp", localAddr)
	if err != nil {
		f.client.logger.Printf("sshtunnel: dial local %s: %v", localAddr, err)
		_ = remoteConn.Close()
		return
	}
	bridge(f.client.logger, remoteConn, localConn)
}
