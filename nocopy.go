package sshtunnel

// noCopy 嵌入后禁止值拷贝；go vet 的 copylocks 会检测。
// 参见 https://pkg.go.dev/sync#noCopy
type noCopy struct{}

func (*noCopy) Lock()   {}
func (*noCopy) Unlock() {}
