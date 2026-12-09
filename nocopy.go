package sshtunnel

// noCopy 嵌入结构体后禁止值拷贝；go vet 的 copylocks 检查会识别 Lock/Unlock 方法。
// Client、Forward 含互斥锁或 Once，拷贝会导致竞态，故嵌入此类型作为编译期/静态检查提示。
// 参见 https://pkg.go.dev/sync#noCopy
type noCopy struct{}

func (*noCopy) Lock()   {}
func (*noCopy) Unlock() {}
