package sshtunnel

import (
	"context"
	"fmt"
	"net"
)

// ForwardLocal 在 localAddr 监听，将连接经 SSH 转到 remoteAddr（等价 ssh -L）。
// localAddr 端口为 0 时由系统分配。
func (c *Client) ForwardLocal(ctx context.Context, localAddr, remoteAddr string) (*Forward, error) {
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

func (f *Forward) serveLocal(ctx context.Context, remoteAddr string) {
	defer close(f.done)
	go func() {
		<-ctx.Done()
		_ = f.ln.Close()
	}()

	for {
		localConn, err := f.ln.Accept()
		if err != nil {
			if !f.closed.Load() {
				f.client.logger.Printf("sshtunnel: local accept: %v", err)
			}
			return
		}
		go f.handleLocalConn(localConn, remoteAddr)
	}
}

func (f *Forward) handleLocalConn(localConn net.Conn, remoteAddr string) {
	remoteConn, err := f.client.ssh.Dial("tcp", remoteAddr)
	if err != nil {
		f.client.logger.Printf("sshtunnel: dial remote %s: %v", remoteAddr, err)
		_ = localConn.Close()
		return
	}
	bridge(f.client.logger, localConn, remoteConn)
}
