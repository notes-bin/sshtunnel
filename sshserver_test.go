package sshtunnel

import (
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// testSSHServer 进程内 SSH 服务端，支持 password、direct-tcpip、tcpip-forward。
type testSSHServer struct {
	noCopy noCopy

	Addr     string
	HostKey  ssh.Signer
	listener net.Listener

	mu       sync.Mutex
	isClosed bool
	forwards map[string]net.Listener
}

func newTestSSHServer(password string) (*testSSHServer, error) {
	hostKey, err := generateRSASigner()
	if err != nil {
		return nil, err
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}

	s := &testSSHServer{
		Addr:     ln.Addr().String(),
		HostKey:  hostKey,
		listener: ln,
		forwards: make(map[string]net.Listener),
	}

	cfg := &ssh.ServerConfig{
		PasswordCallback: func(conn ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if string(pass) == password {
				return nil, nil
			}
			return nil, fmt.Errorf("denied")
		},
	}
	cfg.AddHostKey(hostKey)

	go s.acceptLoop(cfg)
	return s, nil
}

func startTestSSHServer(t testing.TB, password string) *testSSHServer {
	t.Helper()
	s, err := newTestSSHServer(password)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func (s *testSSHServer) Close() error {
	s.mu.Lock()
	s.isClosed = true
	forwardLns := make([]net.Listener, 0, len(s.forwards))
	for _, ln := range s.forwards {
		forwardLns = append(forwardLns, ln)
	}
	clear(s.forwards)
	s.mu.Unlock()

	for _, ln := range forwardLns {
		_ = ln.Close()
	}
	return s.listener.Close()
}

func (s *testSSHServer) acceptLoop(cfg *ssh.ServerConfig) {
	for {
		tcp, err := s.listener.Accept()
		if err != nil {
			return
		}
		go s.handleConn(tcp, cfg)
	}
}

func (s *testSSHServer) handleConn(tcp net.Conn, cfg *ssh.ServerConfig) {
	serverConn, chans, reqs, err := ssh.NewServerConn(tcp, cfg)
	if err != nil {
		_ = tcp.Close()
		return
	}
	defer func() { _ = serverConn.Close() }()
	go s.handleGlobalRequests(serverConn, reqs)
	for newCh := range chans {
		switch newCh.ChannelType() {
		case "direct-tcpip":
			go s.handleDirectTCPIP(newCh)
		default:
			_ = newCh.Reject(ssh.UnknownChannelType, "unknown")
		}
	}
}

func (s *testSSHServer) handleGlobalRequests(serverConn *ssh.ServerConn, reqs <-chan *ssh.Request) {
	for req := range reqs {
		switch req.Type {
		case "tcpip-forward":
			s.handleTCPIPForward(serverConn, req)
		case "cancel-tcpip-forward":
			s.handleCancelTCPIPForward(req)
		default:
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}
}

type directTCPIPExtra struct {
	DestAddr string
	DestPort uint32
	OrigAddr string
	OrigPort uint32
}

func (s *testSSHServer) handleDirectTCPIP(newCh ssh.NewChannel) {
	var extra directTCPIPExtra
	if err := ssh.Unmarshal(newCh.ExtraData(), &extra); err != nil {
		_ = newCh.Reject(ssh.ConnectionFailed, err.Error())
		return
	}
	addr := net.JoinHostPort(extra.DestAddr, fmt.Sprintf("%d", extra.DestPort))
	dest, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		_ = newCh.Reject(ssh.ConnectionFailed, err.Error())
		return
	}
	ch, reqs, err := newCh.Accept()
	if err != nil {
		_ = dest.Close()
		return
	}
	go ssh.DiscardRequests(reqs)
	bridge(discardLogger{}, ch, dest)
}

type tcpipForwardMsg struct {
	Addr string
	Port uint32
}

type forwardedTCPIPExtra struct {
	Addr       string
	Port       uint32
	OriginAddr string
	OriginPort uint32
}

// forwardListenHost 将远端绑定地址映射到测试机可 listen 的地址。
func forwardListenHost(addr string) string {
	if addr == "" || addr == "0.0.0.0" || addr == "::" {
		return "127.0.0.1"
	}
	return addr
}

// forwardKey 用绑定地址+端口索引远端 listener，供 tcpip-forward / cancel 配对。
func forwardKey(addr string, port uint32) string {
	return net.JoinHostPort(forwardListenHost(addr), fmt.Sprintf("%d", port))
}

func (s *testSSHServer) handleTCPIPForward(serverConn *ssh.ServerConn, req *ssh.Request) {
	var msg tcpipForwardMsg
	if err := ssh.Unmarshal(req.Payload, &msg); err != nil {
		if req.WantReply {
			_ = req.Reply(false, nil)
		}
		return
	}

	host := forwardListenHost(msg.Addr)
	ln, err := net.Listen("tcp", net.JoinHostPort(host, fmt.Sprintf("%d", msg.Port)))
	if err != nil {
		if req.WantReply {
			_ = req.Reply(false, nil)
		}
		return
	}
	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		_ = ln.Close()
		if req.WantReply {
			_ = req.Reply(false, nil)
		}
		return
	}
	boundPort := uint32(tcpAddr.Port)

	s.mu.Lock()
	if s.isClosed {
		s.mu.Unlock()
		_ = ln.Close()
		if req.WantReply {
			_ = req.Reply(false, nil)
		}
		return
	}
	s.forwards[forwardKey(msg.Addr, boundPort)] = ln
	s.mu.Unlock()

	if req.WantReply {
		_ = req.Reply(true, ssh.Marshal(struct{ Port uint32 }{Port: boundPort}))
	}

	go s.acceptForwarded(serverConn, ln, msg.Addr, boundPort)
}

func (s *testSSHServer) handleCancelTCPIPForward(req *ssh.Request) {
	var msg tcpipForwardMsg
	if err := ssh.Unmarshal(req.Payload, &msg); err != nil {
		if req.WantReply {
			_ = req.Reply(false, nil)
		}
		return
	}

	key := forwardKey(msg.Addr, msg.Port)
	s.mu.Lock()
	ln := s.forwards[key]
	delete(s.forwards, key)
	s.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
	if req.WantReply {
		_ = req.Reply(true, nil)
	}
}

func (s *testSSHServer) acceptForwarded(serverConn *ssh.ServerConn, ln net.Listener, bindAddr string, bindPort uint32) {
	defer func() {
		_ = ln.Close()
		s.mu.Lock()
		delete(s.forwards, forwardKey(bindAddr, bindPort))
		s.mu.Unlock()
	}()
	for {
		tcp, err := ln.Accept()
		if err != nil {
			return
		}
		go s.openForwardedChannel(serverConn, tcp, bindAddr, bindPort)
	}
}

func (s *testSSHServer) openForwardedChannel(serverConn *ssh.ServerConn, tcp net.Conn, bindAddr string, bindPort uint32) {
	defer func() { _ = tcp.Close() }()
	origin, ok := tcp.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return
	}
	payload := ssh.Marshal(forwardedTCPIPExtra{
		Addr:       bindAddr,
		Port:       bindPort,
		OriginAddr: origin.IP.String(),
		OriginPort: uint32(origin.Port),
	})
	ch, reqs, err := serverConn.OpenChannel("forwarded-tcpip", payload)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	bridge(discardLogger{}, ch, tcp)
}

func generateRSASigner() (ssh.Signer, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	return ssh.NewSignerFromKey(key)
}

// newEchoServer 启动回显 TCP 服务，返回监听地址与关闭函数。
func newEchoServer() (addr string, closeFn func(), err error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				buf := make([]byte, 4096)
				for {
					n, err := c.Read(buf)
					if n > 0 {
						_, _ = c.Write(buf[:n])
					}
					if err != nil {
						return
					}
				}
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }, nil
}

// startEchoServer 启动回显 TCP 服务，返回监听地址。
func startEchoServer(t testing.TB) string {
	t.Helper()
	addr, closeFn, err := newEchoServer()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(closeFn)
	return addr
}

func dialTestClient(t testing.TB, server *testSSHServer, password string) *Client {
	t.Helper()
	c, err := Dial(t.Context(), "test@"+server.Addr,
		WithPassword(password),
		WithHostKeyCallback(ssh.FixedHostKey(server.HostKey.PublicKey())),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}
