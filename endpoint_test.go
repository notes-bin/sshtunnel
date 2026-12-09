package sshtunnel

import "testing"

func TestParseEndpoint(t *testing.T) {
	t.Parallel()
	tests := []struct {
		in      string
		user    string
		host    string
		port    int
		wantErr bool
	}{
		{in: "127.0.0.1:22", host: "127.0.0.1", port: 22},
		{in: "root@127.0.0.1:22", user: "root", host: "127.0.0.1", port: 22},
		{in: "example.com", host: "example.com", port: 0},
		{in: "user@example.com", user: "user", host: "example.com", port: 0},
		{in: "[::1]:22", host: "::1", port: 22},
		{in: "", wantErr: true},
		{in: "@host:22", wantErr: true},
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
			if ep.User != tt.user || ep.Host != tt.host || ep.Port != tt.port {
				t.Fatalf("got %+v want user=%q host=%q port=%d", ep, tt.user, tt.host, tt.port)
			}
		})
	}
}
