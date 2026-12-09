package sshtunnel

import "testing"

func TestParseEndpoint(t *testing.T) {
	t.Parallel()
	tests := []struct {
		in      string
		user    string
		host    string
		port    int
		hasPort bool
		wantErr bool
	}{
		{in: "127.0.0.1:22", host: "127.0.0.1", port: 22, hasPort: true},
		{in: "root@127.0.0.1:22", user: "root", host: "127.0.0.1", port: 22, hasPort: true},
		{in: "example.com", host: "example.com", port: 0, hasPort: false},
		{in: "user@example.com", user: "user", host: "example.com", port: 0, hasPort: false},
		{in: "[::1]:22", host: "::1", port: 22, hasPort: true},
		{in: "[::1]", host: "::1", port: 0, hasPort: false},
		{in: "user@[::1]:22", user: "user", host: "::1", port: 22, hasPort: true},
		{in: "127.0.0.1:0", host: "127.0.0.1", port: 0, hasPort: true},
		{in: "", wantErr: true},
		{in: "@host:22", wantErr: true},
		{in: "[]", wantErr: true},
		{in: "::1", wantErr: true}, // 无括号裸 IPv6：SplitHostPort 无法解析
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			t.Parallel()
			ep, err := parseEndpoint(tt.in)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if ep.user != tt.user || ep.host != tt.host || ep.port != tt.port || ep.hasPort != tt.hasPort {
				t.Fatalf("got %+v want user=%q host=%q port=%d hasPort=%v",
					ep, tt.user, tt.host, tt.port, tt.hasPort)
			}
		})
	}
}
