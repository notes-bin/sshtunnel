package sshtunnel

import (
	"context"
	"fmt"
	"net"
)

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
		return nil, fmt.Errorf("sshtunnel: local and remote addresses are required")
	}

	ln, err := c.ssh.Listen("tcp", remoteAddr)
	if err != nil {
		return nil, fmt.Errorf("sshtunnel: remote listen %s: %w", remoteAddr, err)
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
	localConn, err := (&net.Dialer{}).DialContext(dialCtx, "tcp", localAddr)
	if err != nil {
		f.client.logger.Printf("sshtunnel: dial local %s: %v", localAddr, err)
		_ = remoteConn.Close()
		return
	}
	bridge(f.client.logger, remoteConn, localConn)
}
