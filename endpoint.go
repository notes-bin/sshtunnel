package sshtunnel

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// endpoint 表示可选 user 的 host:port，用于解析 Dial 地址与拼 TCP 目标。
//
// hasPort 为 false 表示调用方未写端口（Dial 会默认填 22）；
// 显式写出 :0 时 hasPort 为 true、port 为 0，由 Dial 判定为非法。
type endpoint struct {
	user    string // 可选；来自 user@ 前缀
	host    string // 主机名或 IP（IPv6 不含方括号）
	port    int    // 端口；仅当 hasPort 为 true 时有意义
	hasPort bool   // 是否在输入中显式给出端口
}

// parseEndpoint 解析 "user@host:port"、"host:port"、"user@host" 或带方括号的 IPv6。
//
// 解析顺序：
//  1. 若含 @，左侧为 user，右侧继续解析；user 或 host 侧为空则非法；
//  2. 形如 [2001:db8::1]（整段方括号、无端口）→ 仅 host，hasPort=false；
//  3. 否则走 net.SplitHostPort；若为 missing port，则整段当作 host、hasPort=false；
//  4. 其它 SplitHostPort 错误原样包装返回；端口须能 strconv.Atoi。
//
// 注意：无端口的裸 IPv6（无方括号）无法与「host:port」消歧，须写成 [addr] 或 [addr]:port。
func parseEndpoint(s string) (*endpoint, error) {
	if s == "" {
		return nil, errors.New("sshtunnel: empty endpoint")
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

	// IPv6 无端口：形如 [2001:db8::1]，SplitHostPort 无法处理「仅方括号」形式。
	if strings.HasPrefix(rest, "[") && strings.HasSuffix(rest, "]") {
		ep.host = rest[1 : len(rest)-1]
		if ep.host == "" {
			return nil, fmt.Errorf("sshtunnel: invalid endpoint %q", s)
		}
		return ep, nil
	}

	host, portStr, err := net.SplitHostPort(rest)
	if err != nil {
		// 用 errors.AsType 识别 missing port，整段当作 host。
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

// addr 返回可用于 net.Dial 的 host:port。
// IPv6 由 JoinHostPort 自动加方括号，避免手工拼接出错。
func (e endpoint) addr() string {
	return net.JoinHostPort(e.host, strconv.Itoa(e.port))
}

// String 返回可打印形式；有 user 时为 user@host:port，否则为 host:port。
func (e endpoint) String() string {
	if e.user != "" {
		return e.user + "@" + e.addr()
	}
	return e.addr()
}
