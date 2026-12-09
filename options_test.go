package sshtunnel

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestDialRequiresAuthAndHostKey(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	_, err := Dial(ctx, "127.0.0.1:1")
	if !errors.Is(err, ErrNoAuth) {
		t.Fatalf("want ErrNoAuth, got %v", err)
	}

	_, err = Dial(ctx, "127.0.0.1:1", WithPassword("x"))
	if !errors.Is(err, ErrNoHostKey) {
		t.Fatalf("want ErrNoHostKey, got %v", err)
	}

	_, err = Dial(ctx, "127.0.0.1:1", WithPassword("x"), WithInsecureIgnoreHostKey())
	if !errors.Is(err, ErrNoUser) {
		t.Fatalf("want ErrNoUser, got %v", err)
	}
}

func TestWithAgentRequiresSock(t *testing.T) {
	// t.Setenv 不能与 t.Parallel 同用；agent 在 Dial 内按 ctx 拨号
	t.Setenv("SSH_AUTH_SOCK", "")
	_, err := Dial(t.Context(), "127.0.0.1:1",
		WithUser("u"),
		WithAgent(),
		WithInsecureIgnoreHostKey(),
	)
	if !errors.Is(err, ErrNoAgentSock) {
		t.Fatalf("want ErrNoAgentSock, got %v", err)
	}
}

func TestWithDialTimeoutValidation(t *testing.T) {
	t.Parallel()
	cfg := defaultDialConfig()
	if err := WithDialTimeout(0)(cfg); err == nil {
		t.Fatal("expected error for zero timeout")
	}
	if err := WithDialTimeout(time.Second)(cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.dialTimeout != time.Second {
		t.Fatalf("got %v", cfg.dialTimeout)
	}
}

func TestWithUserEmpty(t *testing.T) {
	t.Parallel()
	cfg := defaultDialConfig()
	if err := WithUser("")(cfg); err == nil {
		t.Fatal("expected error")
	}
}

func TestWithPasswordEmpty(t *testing.T) {
	t.Parallel()
	cfg := defaultDialConfig()
	if err := WithPassword("")(cfg); err == nil {
		t.Fatal("expected error for empty password")
	}
}

func TestInsecureHostKeyCannotDowngrade(t *testing.T) {
	t.Parallel()
	cfg := defaultDialConfig()
	cb := func(string, net.Addr, ssh.PublicKey) error { return nil }
	if err := WithHostKeyCallback(cb)(cfg); err != nil {
		t.Fatal(err)
	}
	if err := WithInsecureIgnoreHostKey()(cfg); err == nil {
		t.Fatal("expected error when ignoring host key after verification configured")
	}
}

func TestHostKeyCallbackCanUpgradeInsecure(t *testing.T) {
	t.Parallel()
	cfg := defaultDialConfig()
	if err := WithInsecureIgnoreHostKey()(cfg); err != nil {
		t.Fatal(err)
	}
	cb := func(string, net.Addr, ssh.PublicKey) error { return nil }
	if err := WithHostKeyCallback(cb)(cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.insecureHostKey {
		t.Fatal("expected insecureHostKey cleared after upgrade")
	}
}

func TestDialContextCancel(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := Dial(ctx, "127.0.0.1:1",
		WithUser("u"),
		WithPassword("p"),
		WithInsecureIgnoreHostKey(),
	)
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestDialRejectsExplicitPortZero(t *testing.T) {
	t.Parallel()
	_, err := Dial(t.Context(), "127.0.0.1:0",
		WithUser("u"),
		WithPassword("p"),
		WithInsecureIgnoreHostKey(),
	)
	if err == nil {
		t.Fatal("expected error for explicit port 0")
	}
}
