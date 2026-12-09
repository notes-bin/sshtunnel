# sshtunnel

在一条 SSH 会话上提供本地转发（`-L`）、远程转发（`-R`）与动态 SOCKS5（`-D`）的 Go 库。

要求 **Go 1.27+**。

```bash
go get github.com/notes-bin/sshtunnel
```

## 功能

| 方法 | 等价命令 | 数据路径 |
|------|----------|----------|
| `ForwardLocal` | `ssh -L` | 本机端口 → 经 SSH → 远端目标 |
| `ForwardRemote` | `ssh -R` | 远端端口 → 经 SSH → 本机目标 |
| `ForwardDynamic` | `ssh -D` | 本机 SOCKS5（仅 CONNECT）→ 经 SSH → 动态目标 |

相对常见简易库的改进：

- **会话复用**：一条 `Client` 上可同时挂多条 `-L` / `-R` / `-D`
- **强制 host key 校验**（除非显式 `WithInsecureIgnoreHostKey`）
- 认证支持私钥、密码、ssh-agent，可组合

## 架构

扁平单包。核心对象关系：

```
Dial(opts) ──► Client (*ssh.Client + 转发表)
                  │
                  ├── ForwardLocal    ──► Forward (本地 net.Listen)
                  ├── ForwardRemote   ──► Forward (ssh.Listen 远端)
                  └── ForwardDynamic  ──► Forward (本地 SOCKS5)
                         │
                         └── 每条业务连接：Accept → dial → bridge(io.Copy ↔)
```

- `Client` 持有底层 `golang.org/x/crypto/ssh` 客户端，用互斥锁管理活跃 `Forward` 集合。
- 每条 `Forward` 有独立 accept 循环；单连接失败只记日志，不拖垮会话。
- `bridge` 双向 `io.Copy`，任一方向结束即关闭两端。

## 快速开始（本地转发）

```go
ctx := context.Background()
client, err := sshtunnel.Dial(ctx, "root@jump.example.com:22",
    sshtunnel.WithPrivateKeyPath("/Users/me/.ssh/id_rsa", ""),
    sshtunnel.WithKnownHosts("/Users/me/.ssh/known_hosts"),
)
if err != nil {
    log.Fatal(err)
}
defer client.Close()

fwd, err := client.ForwardLocal(ctx, "127.0.0.1:19090", "127.0.0.1:19090")
if err != nil {
    log.Fatal(err)
}
defer fwd.Close()

// 访问 http://127.0.0.1:19090 即到达远端 127.0.0.1:19090
select {}
```

本地监听端口为 `0` 时由系统分配，用 `fwd.Addr()` 读取实际地址。

## 远程转发与 SOCKS

```go
// -R：跳板机本机 :8080 → 转到你本机 :3000（默认绑 127.0.0.1，避免对外暴露）
// 需跳板机 sshd 允许远端转发（AllowTcpForwarding 等）
fwd, err := client.ForwardRemote(ctx, "127.0.0.1:8080", "127.0.0.1:3000")

// -D：本机 SOCKS5，目标由客户端在 CONNECT 中指定（务必绑回环）
fwd, err := client.ForwardDynamic(ctx, "127.0.0.1:1080")
```

SOCKS5 仅实现无认证 + CONNECT（IPv4 / IPv6 / 域名）；不支持 UDP ASSOCIATE 与用户名密码认证。

**安全提示：** `ForwardDynamic` / `ForwardLocal` 绑 `0.0.0.0` 会把入口暴露给可达网络；`ForwardRemote` 绑 `0.0.0.0` 且远端 `GatewayPorts` 放开时，可能对远端网络暴露本机服务。绑定地址、SOCKS CONNECT 目标与密钥路径均须由调用方视为受信配置（与 `ssh -L/-R/-D` 对齐，库侧不做强制沙箱）。

## 认证与安全选项

```go
sshtunnel.WithPassword("secret")
sshtunnel.WithPrivateKeyPath("/home/me/.ssh/id_rsa", "") // 第二参数为密钥口令
sshtunnel.WithPrivateKey(pemBytes, passphrase)
sshtunnel.WithAgent()                                    // SSH_AUTH_SOCK
sshtunnel.WithKnownHosts("/home/me/.ssh/known_hosts")
sshtunnel.WithHostKeyCallback(cb)
sshtunnel.WithInsecureIgnoreHostKey()                    // 危险：仅测试；不能覆盖已配置的严格校验
sshtunnel.WithLogger(logger)
sshtunnel.WithDialTimeout(30 * time.Second)
sshtunnel.WithUser("root")                               // 覆盖 addr 中的 user
```

未配置任何认证方式时 `Dial` 返回 `ErrNoAuth`；未配置 host key 校验时返回 `ErrNoHostKey`。握手默认使用 `ssh.SupportedAlgorithms`（排除已知弱算法）。

`addr` 支持 `host:port`、`user@host:port`、`user@host`（端口默认 22），以及带方括号的 IPv6。

## 生命周期与并发

| 操作 | 行为 |
|------|------|
| `ctx` 取消 | 停止该条转发的 Accept（不再接新连接） |
| `Forward.Close` | 幂等；关 listener、等 accept 循环退出；**不**强杀已有 bridge |
| `Client.Close` | 关闭全部转发并断开 SSH；已有 bridge 随 SSH 结束 |
| 单连接 dial/copy 失败 | 只关闭该连接并打日志（若配置了 `Logger`） |

拨号超时默认 30s（`WithDialTimeout`），同时受调用方 `ctx` deadline 约束（取较早者）。SSH 握手阶段会对 TCP 连接设 deadline，成功后清除，以免影响长连接。

可识别错误：`ErrClosed`、`ErrNoAuth`、`ErrNoHostKey`（配合 `errors.Is`）。

## 明确不做（v1）

自动重连、ProxyJump、CLI、SOCKS UDP、配置文件、OpenSSH 风格 `-L` 字符串 DSL。

## License

MIT
