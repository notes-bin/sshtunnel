package sshtunnel

// Logger 为可选诊断日志接口；默认静默。
//
// 实现必须并发安全：Accept、拨号失败与 bridge 两侧 Copy 可能同时 Printf。
// 标准库 log.Logger 满足该要求；自定义实现请自行加锁。
type Logger interface {
	Printf(format string, args ...any)
}

// discardLogger 丢弃所有日志，作为未配置 WithLogger 时的默认实现。
type discardLogger struct{}

func (discardLogger) Printf(string, ...any) {}

var _ Logger = discardLogger{}
