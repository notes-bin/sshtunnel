# sshtunnel

在一条 SSH 会话上提供本地转发（`-L`）、远程转发（`-R`）与动态 SOCKS5（`-D`）的 Go 库。

要求 **Go 1.27+**。

```bash
go get github.com/notes-bin/sshtunnel
```

## 功能

| 方法 | 等价命令 | 说明 |
|------|----------|------|
| `ForwardLocal` | `ssh -L` | 本机端口 → 经 SSH → 远端目标 |
| `ForwardRemote` | `ssh -R` | 远端端口 → 经 SSH → 本机目标 |
| `ListenSOCKS` | `ssh -D` | 本机 SOCKS5（仅 CONNECT） |

相对常见简易库的改进：

- **会话复用**：一条 `Client` 上可挂多条转发
- **强制 host key 校验**（除非显式 `WithInsecureIgnoreHostKey`）
- 认证支持私钥、密码、ssh-agent

## 快速开始（本地转发）

```go
ctx := context.Background()
client, err := sshtunnel.Dial(ctx, "root@124.222.72.25:22",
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

## 认证与安全选项

```go
sshtunnel.WithPassword("secret")
sshtunnel.WithPrivateKeyPath("/home/me/.ssh/id_rsa", "")   // 第二参数为密钥口令
sshtunnel.WithPrivateKey(pemBytes, passphrase)
sshtunnel.WithAgent()                                      // SSH_AUTH_SOCK
sshtunnel.WithKnownHosts("/home/me/.ssh/known_hosts")
sshtunnel.WithHostKeyCallback(cb)
sshtunnel.WithInsecureIgnoreHostKey()                      // 危险：仅测试
sshtunnel.WithLogger(logger)
sshtunnel.WithDialTimeout(30 * time.Second)
sshtunnel.WithUser("root")                                 // 覆盖 addr 中的 user
```

未配置任何认证方式，或未配置 host key 校验时，`Dial` 会失败。

## 远程转发与 SOCKS

```go
// -R：别人连跳板机 :8080 → 转到你本机 :3000
fwd, err := client.ForwardRemote(ctx, "0.0.0.0:8080", "127.0.0.1:3000")

// -D：本机 SOCKS5
fwd, err := client.ListenSOCKS(ctx, "127.0.0.1:1080")
```

## 明确不做（v1）

自动重连、ProxyJump、CLI、SOCKS UDP、配置文件。

## License

MIT
