package sshtunnel

// Logger 为可选诊断日志接口；默认静默。
// 由本包消费（Client），调用方实现后经 WithLogger 注入。
type Logger interface {
	Printf(format string, args ...any)
}

// discardLogger 丢弃所有日志。
type discardLogger struct{}

func (discardLogger) Printf(string, ...any) {}

var _ Logger = discardLogger{}
