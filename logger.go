package sshtunnel

// Logger 为可选诊断日志接口；默认静默。
type Logger interface {
	Printf(format string, args ...any)
}

// discardLogger 丢弃所有日志。
type discardLogger struct{}

func (discardLogger) Printf(string, ...any) {}
