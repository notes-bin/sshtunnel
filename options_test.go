package sshtunnel

import (
	"context"
	"errors"
	"testing"
	"time"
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
