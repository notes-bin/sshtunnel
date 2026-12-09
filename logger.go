package sshtunnel

// Logger 为可选诊断日志接口；默认静默。
//
// 由本包在 Accept 失败、拨号失败、bridge 拷贝错误等路径调用。
// 调用方实现后经 WithLogger 注入；可用 log.Logger 或任意适配 Printf 的类型。
type Logger interface {
	Printf(format string, args ...any)
}

// discardLogger 丢弃所有日志，作为未配置 WithLogger 时的默认实现。
type discardLogger struct{}

func (discardLogger) Printf(string, ...any) {}

var _ Logger = discardLogger{}
