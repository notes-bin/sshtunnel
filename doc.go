// Package sshtunnel 在一条 SSH 会话上提供本地转发（-L）、远程转发（-R）
// 与动态 SOCKS5 代理（-D）。
//
// 典型用法：Dial 建立会话后调用 ForwardLocal / ForwardRemote / ListenSOCKS。
// 必须显式配置 host key 校验（WithKnownHosts 或 WithHostKeyCallback），
// 除非故意使用 WithInsecureIgnoreHostKey。
package sshtunnel
