package sshtunnel

import (
	"fmt"
	"net"
	"os"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// privateKeyAuth 将 PEM 私钥转为 ssh.AuthMethod。
//
// 加密与非加密私钥的解析 API 不同：带口令必须用 ParsePrivateKeyWithPassphrase，
// 不能先 ParsePrivateKey 再「覆盖」口令。passphrase 非空走前者，否则走后者。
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

// agentAuth 通过 SSH_AUTH_SOCK 使用 ssh-agent，返回 PublicKeysCallback。
//
// 构造时先探测 sock 可达；每次认证回调内单独 Dial/Close，避免长期占用 FD。
// sock 未设置或无法 dial 时返回 error。
func agentAuth() (ssh.AuthMethod, error) {
	sock := os.Getenv("SSH_AUTH_SOCK")
	if sock == "" {
		return nil, fmt.Errorf("sshtunnel: SSH_AUTH_SOCK is empty")
	}
	// 尽早失败：构造 Option 时确认 agent 可达
	conn, err := net.Dial("unix", sock)
	if err != nil {
		return nil, fmt.Errorf("sshtunnel: dial ssh-agent: %w", err)
	}
	_ = conn.Close()

	return ssh.PublicKeysCallback(func() ([]ssh.Signer, error) {
		conn, err := net.Dial("unix", sock)
		if err != nil {
			return nil, fmt.Errorf("sshtunnel: dial ssh-agent: %w", err)
		}
		defer func() { _ = conn.Close() }()
		return agent.NewClient(conn).Signers()
	}), nil
}
