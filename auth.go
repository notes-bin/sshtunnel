package sshtunnel

import (
	"fmt"
	"net"
	"os"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// privateKeyAuth 将 PEM 私钥转为 AuthMethod。
// 加密与非加密私钥 API 不同，不能先 Parse 再覆盖口令。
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

// agentAuth 连接 SSH_AUTH_SOCK 并返回 AuthMethod。
//
// 返回的 net.Conn 必须在整次 SSH 握手（含 Sign）完成前保持打开：
// PublicKeysCallback 先取 Signers，返回后再 Sign，过早 Close 会导致签名失败。
// 由 Dial 在握手结束后关闭 conn。
func agentAuth() (ssh.AuthMethod, net.Conn, error) {
	sock := os.Getenv("SSH_AUTH_SOCK")
	if sock == "" {
		return nil, nil, fmt.Errorf("sshtunnel: SSH_AUTH_SOCK is empty")
	}
	conn, err := net.Dial("unix", sock)
	if err != nil {
		return nil, nil, fmt.Errorf("sshtunnel: dial ssh-agent: %w", err)
	}
	ag := agent.NewClient(conn)
	return ssh.PublicKeysCallback(ag.Signers), conn, nil
}
