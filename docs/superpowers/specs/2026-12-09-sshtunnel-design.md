# sshtunnel 设计文档

日期：2026-12-09  
模块：`github.com/notes-bin/sshtunnel`

## 目标

提供可 `import` 的 Go 库，在一条 SSH 会话上支持本地转发（`-L`）、远程转发（`-R`）与动态 SOCKS5（`-D`）。

## 非目标（v1）

- CLI、配置文件
- 自动重连、ProxyJump 多跳
- SOCKS UDP ASSOCIATE
- OpenSSH 风格字符串 DSL

## 架构

扁平单包。`Client` 持有 `*ssh.Client`；`ForwardLocal` / `ForwardRemote` / `ForwardDynamic` 在其上挂载转发；`Forward` 表示一条可关闭的转发。

认证：私钥（含可选口令）、密码、ssh-agent，可组合。  
配置：功能选项 `Option func(*dialConfig) error`（校验失败返回 error，不 panic）。

安全：必须配置 host key 校验（`WithKnownHosts` 或 `WithHostKeyCallback`）；禁止默认忽略；显式 `WithInsecureIgnoreHostKey` 为危险出口。

## API

```go
func Dial(ctx context.Context, addr string, opts ...Option) (*Client, error)
func (c *Client) ForwardLocal(ctx context.Context, localAddr, remoteAddr string) (*Forward, error)
func (c *Client) ForwardRemote(ctx context.Context, remoteAddr, localAddr string) (*Forward, error)
func (c *Client) ForwardDynamic(ctx context.Context, localAddr string) (*Forward, error)
func (c *Client) Close() error
func (f *Forward) Close() error
func (f *Forward) Addr() net.Addr
```

`addr` 支持 `host:port` 与 `user@host:port`；`WithUser` 覆盖地址中的用户。

## 并发与生命周期

- 每条转发独立 accept 循环；每条业务连接双向 `io.Copy`
- `Client` 用 mutex 管理转发列表；`Close` 幂等
- 拨号超时可配置（默认 30s）；`ctx` 取消停止新建
- 单连接失败不拖垮会话

## 测试

单元：endpoint、options、SOCKS5 解析。  
集成：进程内 SSH server + TCP echo，覆盖 L/R/D。
