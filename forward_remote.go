package sshtunnel

import (
	"context"
	"fmt"
	"net"
)

// ForwardRemote 在远端 remoteAddr 监听，将连接转到本机 localAddr（等价 ssh -R）。
func (c *Client) ForwardRemote(ctx context.Context, remoteAddr, localAddr string) (*Forward, error) {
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

func (f *Forward) serveRemote(ctx context.Context, localAddr string) {
	defer close(f.done)
	go func() {
		<-ctx.Done()
		_ = f.ln.Close()
	}()

	for {
		remoteConn, err := f.ln.Accept()
		if err != nil {
			if !f.closed.Load() {
				f.client.logger.Printf("sshtunnel: remote accept: %v", err)
			}
			return
		}
		go f.handleRemoteConn(remoteConn, localAddr)
	}
}

func (f *Forward) handleRemoteConn(remoteConn net.Conn, localAddr string) {
	localConn, err := net.Dial("tcp", localAddr)
	if err != nil {
		f.client.logger.Printf("sshtunnel: dial local %s: %v", localAddr, err)
		_ = remoteConn.Close()
		return
	}
	bridge(f.client.logger, remoteConn, localConn)
}
