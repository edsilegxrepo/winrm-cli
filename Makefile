BIN_NAME := winrm-cli
CMD_PATH := ./cmd/winrm-cli
VERSION  ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS  := -s -w -X main.version=$(VERSION)

.PHONY: all build build-windows test vet clean

all: vet test build

build:
	mkdir -p bin
	CGO_ENABLED=0 GOOS=linux go build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o bin/$(BIN_NAME) $(CMD_PATH)

build-windows:
	mkdir -p bin/windows
	CGO_ENABLED=0 GOOS=windows go build -buildmode=pie -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o bin/windows/$(BIN_NAME).exe $(CMD_PATH)

vet:
	go vet ./...

test:
	go test -trimpath -buildvcs=false -v ./...

clean:
	rm -rf bin
