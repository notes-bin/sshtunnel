package sshtunnel_test

import (
	"context"
	"fmt"
	"log"

	"github.com/notes-bin/sshtunnel"
)

// ExampleDial 展示用私钥与 known_hosts 建立会话并做本地转发（ssh -L）。
func ExampleDial() {
	ctx := context.Background()
	client, err := sshtunnel.Dial(ctx, "user@jump.example.com:22",
		sshtunnel.WithPrivateKeyPath("/home/me/.ssh/id_rsa", ""),
		sshtunnel.WithKnownHosts("/home/me/.ssh/known_hosts"),
	)
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = client.Close() }()

	fwd, err := client.ForwardLocal(ctx, "127.0.0.1:8080", "127.0.0.1:80")
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = fwd.Close() }()

	fmt.Println("local forward listening on", fwd.Addr())
}

// ExampleClient_ForwardRemote 展示远程转发（ssh -R）。
func ExampleClient_ForwardRemote() {
	ctx := context.Background()
	client, err := sshtunnel.Dial(ctx, "user@jump.example.com:22",
		sshtunnel.WithAgent(),
		sshtunnel.WithKnownHosts("/home/me/.ssh/known_hosts"),
	)
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = client.Close() }()

	fwd, err := client.ForwardRemote(ctx, "127.0.0.1:8080", "127.0.0.1:3000")
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = fwd.Close() }()

	fmt.Println("remote forward listening on", fwd.Addr())
}

// ExampleClient_ForwardDynamic 展示动态 SOCKS5 代理（ssh -D）。
func ExampleClient_ForwardDynamic() {
	ctx := context.Background()
	client, err := sshtunnel.Dial(ctx, "user@jump.example.com:22",
		sshtunnel.WithPrivateKeyPath("/home/me/.ssh/id_rsa", ""),
		sshtunnel.WithKnownHosts("/home/me/.ssh/known_hosts"),
	)
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = client.Close() }()

	fwd, err := client.ForwardDynamic(ctx, "127.0.0.1:1080")
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = fwd.Close() }()

	fmt.Println("socks5 listening on", fwd.Addr())
}
