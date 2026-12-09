package sshtunnel_test

import (
	"context"
	"fmt"
	"log"

	"github.com/notes-bin/sshtunnel"
)

func ExampleDial_forwardLocal() {
	ctx := context.Background()
	client, err := sshtunnel.Dial(ctx, "root@jump.example.com:22",
		sshtunnel.WithPrivateKeyPath("/path/to/id_rsa", ""),
		sshtunnel.WithKnownHosts("/path/to/known_hosts"),
	)
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = client.Close() }()

	fwd, err := client.ForwardLocal(ctx, "127.0.0.1:19090", "127.0.0.1:19090")
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = fwd.Close() }()

	fmt.Println("local forward listening on", fwd.Addr())
}

func ExampleClient_ListenSOCKS() {
	ctx := context.Background()
	client, err := sshtunnel.Dial(ctx, "user@jump.example.com:22",
		sshtunnel.WithAgent(),
		sshtunnel.WithKnownHosts("/path/to/known_hosts"),
	)
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = client.Close() }()

	fwd, err := client.ListenSOCKS(ctx, "127.0.0.1:1080")
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = fwd.Close() }()

	fmt.Println("socks5 listening on", fwd.Addr())
}
