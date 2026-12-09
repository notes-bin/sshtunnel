package sshtunnel

import (
	"fmt"
	"net"
	"os"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// privateKeyAuth 将 PEM 私钥转为 AuthMethod。
func privateKeyAuth(pemBytes []byte, passphrase string) (ssh.AuthMethod, error) {
	var (
		signer ssh.Signer
		err    error
	)
	// 加密与非加密私钥 API 不同，不能先 Parse 再覆盖。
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

// agentAuth 连接 SSH_AUTH_SOCK 上的 agent。
func agentAuth() (ssh.AuthMethod, error) {
	sock := os.Getenv("SSH_AUTH_SOCK")
	if sock == "" {
		return nil, fmt.Errorf("sshtunnel: SSH_AUTH_SOCK is empty")
	}
	conn, err := net.Dial("unix", sock)
	if err != nil {
		return nil, fmt.Errorf("sshtunnel: dial ssh-agent: %w", err)
	}
	// PublicKeysCallback 每次认证会重新取 signers；连接需保持到 Dial 完成。
	// 此处将 conn 交给 callback 闭包持有，Dial 结束后由 GC 回收；
	// 调用方可改用显式密钥以避免长期占用 agent socket。
	ag := agent.NewClient(conn)
	return ssh.PublicKeysCallback(func() ([]ssh.Signer, error) {
		return ag.Signers()
	}), nil
}
