package sshtunnel

import (
	"context"
	"fmt"
	"net"
	"os"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// privateKeyAuth 将 PEM 编码的私钥转为 ssh.AuthMethod。
//
// 加密与非加密私钥须走不同解析 API：不能先 ParsePrivateKey 再「补」口令；
// 口令非空时用 ParsePrivateKeyWithPassphrase，否则用 ParsePrivateKey。
func privateKeyAuth(pemBytes []byte, passphrase string) (ssh.AuthMethod, error) {
	var (
		signer ssh.Signer
		err    error
	)
	if passphrase != "" {
		signer, err = ssh.ParsePrivateKeyWithPassphrase(pemBytes, []byte(passphrase))
	} else {
		signer, err = ssh.ParsePrivateKey(pemBytes)
	}
	if err != nil {
		return nil, fmt.Errorf("sshtunnel: parse private key: %w", err)
	}
	return ssh.PublicKeys(signer), nil
}

// agentAuth 连接 SSH_AUTH_SOCK 并返回基于 agent 的 AuthMethod。
//
// 拨号使用 DialContext，尊重 ctx 取消与截止时间。连接前用 Stat 确认路径是
// Unix socket（ModeSocket），避免把普通文件误当成 agent 套接字。
//
// 返回的 net.Conn 必须在整次 SSH 握手（含 Sign）完成前保持打开：
// PublicKeysCallback 会先调用 Signers 取密钥列表，握手过程中再 Sign；
// 若过早 Close，签名阶段会失败。由 Dial 在握手结束后关闭 conn。
func agentAuth(ctx context.Context) (ssh.AuthMethod, net.Conn, error) {
	sock := os.Getenv("SSH_AUTH_SOCK")
	if sock == "" {
		return nil, nil, ErrNoAgentSock
	}
	fi, err := os.Stat(sock)
	if err != nil {
		return nil, nil, fmt.Errorf("sshtunnel: ssh-agent socket: %w", err)
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return nil, nil, fmt.Errorf("sshtunnel: ssh_auth_sock is not a unix socket")
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", sock)
	if err != nil {
		// 与 Dial 握手失败路径一致：ctx 取消时优先返回 ctx 错误。
		if cerr := ctx.Err(); cerr != nil {
			return nil, nil, cerr
		}
		return nil, nil, fmt.Errorf("sshtunnel: dial ssh-agent: %w", err)
	}
	ag := agent.NewClient(conn)
	return ssh.PublicKeysCallback(ag.Signers), conn, nil
}
