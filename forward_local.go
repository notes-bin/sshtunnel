package sshtunnel

import (
	"context"
	"fmt"
	"net"
)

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
		return nil, fmt.Errorf("sshtunnel: local and remote addresses are required")
	}

	ln, err := net.Listen("tcp", localAddr)
	if err != nil {
		return nil, fmt.Errorf("sshtunnel: listen %s: %w", localAddr, err)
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
		f.client.logger.Printf("sshtunnel: dial remote %s: %v", remoteAddr, err)
		_ = localConn.Close()
		return
	}
	bridge(f.client.logger, localConn, remoteConn)
}
