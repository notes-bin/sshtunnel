# sshtunnel：扁平库，无 cmd 二进制。
GO ?= go

.PHONY: all test test-race fmt vet lint audit clean help

all: fmt vet test

## test: 运行测试
test:
	$(GO) test ./...

## test-race: 竞态检测
test-race:
	$(GO) test -race ./...

## fmt: 格式化
fmt:
	gofmt -w -s .

## vet: 静态检查
vet:
	$(GO) vet ./...

## lint: golangci-lint
lint:
	golangci-lint run ./...

## audit: 依赖漏洞扫描
audit:
	govulncheck ./...

## clean: 清理测试缓存与覆盖率产物
clean:
	$(GO) clean -testcache
	rm -f coverage.out coverage.html

## help: 列出目标
help:
	@grep -E '^## ' $(MAKEFILE_LIST) | sed 's/^## //'
