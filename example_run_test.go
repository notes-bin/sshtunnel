package sshtunnel

import (
	"context"
	"fmt"
	"io"
	"net"
	"time"

	"golang.org/x/crypto/ssh"
)

// ExampleClient_ForwardLocal 为可执行示例：进程内 SSH + echo，验证本地转发回环。
func ExampleClient_ForwardLocal() {
	const password = "secret"

	sshSrv, err := newTestSSHServer(password)
	if err != nil {
		panic(err)
	}
	defer func() { _ = sshSrv.Close() }()

	echoAddr, closeEcho, err := newEchoServer()
	if err != nil {
		panic(err)
	}
	defer closeEcho()

	ctx := context.Background()
	client, err := Dial(ctx, "test@"+sshSrv.Addr,
		WithPassword(password),
		WithHostKeyCallback(ssh.FixedHostKey(sshSrv.HostKey.PublicKey())),
	)
	if err != nil {
		panic(err)
	}
	defer func() { _ = client.Close() }()

	fwd, err := client.ForwardLocal(ctx, "127.0.0.1:0", echoAddr)
	if err != nil {
		panic(err)
	}
	defer func() { _ = fwd.Close() }()

	conn, err := net.DialTimeout("tcp", fwd.Addr().String(), 2*time.Second)
	if err != nil {
		panic(err)
	}
	defer func() { _ = conn.Close() }()

	msg := []byte("hello-example")
	if _, err := conn.Write(msg); err != nil {
		panic(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		panic(err)
	}
	fmt.Println(string(buf))
	// Output:
	// hello-example
}
