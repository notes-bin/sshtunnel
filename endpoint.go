package sshtunnel

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// endpoint 表示可选 user 的 host:port。
type endpoint struct {
	User string
	Host string
	Port int
}

var _ fmt.Stringer = endpoint{}

// parseEndpoint 解析 "user@host:port"、"host:port" 或 "user@host"（port 缺省为 0）。
func parseEndpoint(s string) (*endpoint, error) {
	if s == "" {
		return nil, fmt.Errorf("sshtunnel: empty endpoint")
	}

	ep := &endpoint{}
	rest := s
	if user, host, ok := strings.Cut(s, "@"); ok {
		if user == "" || host == "" {
			return nil, fmt.Errorf("sshtunnel: invalid endpoint %q", s)
		}
		ep.User = user
		rest = host
	}

	// IPv6 无端口：形如 [2001:db8::1]
	if strings.HasPrefix(rest, "[") && strings.HasSuffix(rest, "]") {
		ep.Host = rest[1 : len(rest)-1]
		return ep, nil
	}

	host, portStr, err := net.SplitHostPort(rest)
	if err != nil {
		// 无端口：整段当作 host
		if strings.Contains(err.Error(), "missing port") {
			ep.Host = rest
			return ep, nil
		}
		return nil, fmt.Errorf("sshtunnel: parse endpoint %q: %w", s, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, fmt.Errorf("sshtunnel: invalid port in %q: %w", s, err)
	}
	ep.Host = host
	ep.Port = port
	return ep, nil
}

func (e endpoint) addr() string {
	return net.JoinHostPort(e.Host, strconv.Itoa(e.Port))
}

func (e endpoint) String() string {
	if e.User != "" {
		return e.User + "@" + e.addr()
	}
	return e.addr()
}
