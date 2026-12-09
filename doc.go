// Package sshtunnel 在一条 SSH 会话上提供本地转发（-L）、远程转发（-R）
// 与动态 SOCKS5 代理（-D）的可嵌入 Go 库。
//
// # 概览
//
// 典型用法：用 Dial 建立 Client，再调用 ForwardLocal / ForwardRemote /
// ForwardDynamic 挂载一条或多条转发。所有转发共享同一条 SSH 连接；Client.Close
// 会关闭全部转发并断开会话。
//
//	client, err := sshtunnel.Dial(ctx, "user@jump:22",
//	    sshtunnel.WithPrivateKeyPath("/home/me/.ssh/id_rsa", ""),
//	    sshtunnel.WithKnownHosts("/home/me/.ssh/known_hosts"),
//	)
//	fwd, err := client.ForwardLocal(ctx, "127.0.0.1:8080", "127.0.0.1:80")
//
// 私钥与 known_hosts 路径须由调用方展开（本库不会解释 "~"）。
//
// # 模块职责
//
//   - client.go：Dial / Close、会话状态、转发登记与握手超时/取消；
//   - options.go / auth.go：Option 与认证（密码、私钥、ssh-agent）、host key；
//   - endpoint.go：Dial 地址解析（user@host:port、IPv6 方括号）；
//   - forward.go：-L/-R、统一 acceptLoop 与双向 bridge；
//   - socks.go：-D（SOCKS5 无认证 + CONNECT）。
//
// # 安全
//
// 必须显式配置主机密钥（host key）校验（WithKnownHosts 或 WithHostKeyCallback），
// 否则 Dial 返回 ErrNoHostKey。仅在测试或明确接受风险时使用
// WithInsecureIgnoreHostKey；若已配置严格校验，再调用 insecure 选项会返回错误
// （防止 Option 顺序导致静默关闭 MITM 防护）。同样必须配置至少一种认证方式，
// 否则返回 ErrNoAuth。Dial 默认使用 ssh.SupportedAlgorithms，不协商已知弱算法。
//
// ForwardDynamic 为无认证代理：勿绑定非回环地址，否则等于开放代理。
// ForwardLocal / ForwardDynamic 的 localAddr、ForwardRemote 的目标地址须由调用方
// 视为受信配置；本库不对 0.0.0.0 绑定或 SOCKS CONNECT 目标做强制限制（与 ssh -L/-R/-D 对齐）。
// ForwardRemote 使用 0.0.0.0 且远端 GatewayPorts 放开时，可能对外暴露本机服务。
// 私钥与 known_hosts 路径亦须受信，本库不做路径沙箱。
//
// # 生命周期
//
// 每条转发的 Accept 循环绑定调用方传入的 ctx：ctx 取消后停止接受新连接。
// Forward.Close 幂等，停止 Accept 并等待 accept 循环退出，但不强制打断
// 已在 bridge 中的业务连接；那些连接在对端关闭或 Client.Close 时结束。
// Accept 对每条连接无界派发 goroutine（v1 无限流）；勿将无认证 SOCKS 暴露到不可信网络。
//
// # 非目标（v1）
//
// 本包不做自动重连、ProxyJump、CLI、SOCKS UDP ASSOCIATE、连接数上限或配置文件解析。
package sshtunnel
