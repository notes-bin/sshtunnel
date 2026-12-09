package sshtunnel

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// endpoint 表示可选 user 的 host:port，用于解析 Dial 地址与拼 TCP 目标。
// hasPort 为 false 表示调用方未写端口（Dial 会默认填 22）；显式 :0 时 hasPort 为 true。
type endpoint struct {
	user    string
	host    string
	port    int
	hasPort bool
}

var _ fmt.Stringer = endpoint{}

// parseEndpoint 解析 "user@host:port"、"host:port"、"user@host" 或带方括号的 IPv6。
//
// 解析顺序：
//  1. 若含 @，左侧为 user，右侧继续解析；
//  2. 形如 [2001:db8::1]（整段方括号、无端口）→ 仅 host，hasPort=false；
//  3. 否则走 net.SplitHostPort；若为 missing port，则整段当作 host、hasPort=false；
//  4. 其它 SplitHostPort 错误原样包装返回。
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
		ep.user = user
		rest = host
	}

	// IPv6 无端口：形如 [2001:db8::1]
	if strings.HasPrefix(rest, "[") && strings.HasSuffix(rest, "]") {
		ep.host = rest[1 : len(rest)-1]
		if ep.host == "" {
			return nil, fmt.Errorf("sshtunnel: invalid endpoint %q", s)
		}
		return ep, nil
	}

	host, portStr, err := net.SplitHostPort(rest)
	if err != nil {
		if addrErr, ok := errors.AsType[*net.AddrError](err); ok && addrErr.Err == "missing port in address" {
			ep.host = rest
			return ep, nil
		}
		return nil, fmt.Errorf("sshtunnel: parse endpoint %q: %w", s, err)
	}
	if host == "" {
		return nil, fmt.Errorf("sshtunnel: invalid endpoint %q", s)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, fmt.Errorf("sshtunnel: invalid port in %q: %w", s, err)
	}
	ep.host = host
	ep.port = port
	ep.hasPort = true
	return ep, nil
}

// addr 返回可用于 net.Dial 的 host:port（IPv6 由 JoinHostPort 正确加方括号）。
func (e endpoint) addr() string {
	return net.JoinHostPort(e.host, strconv.Itoa(e.port))
}

// String 返回可打印形式；有 user 时为 user@host:port。
func (e endpoint) String() string {
	if e.user != "" {
		return e.user + "@" + e.addr()
	}
	return e.addr()
}
