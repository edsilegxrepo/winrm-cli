BUILD_GO ?= ../../private/devops/build_tasks/build_go.sh
GO_TASK  := bash $(BUILD_GO)

.PHONY: all build build-windows build-all test vet lint package clean

all: lint test build

build:
	$(GO_TASK) --linux --compile-only

build-windows:
	$(GO_TASK) --windows --compile-only

build-all:
	$(GO_TASK) --all-platform --compile-only

test:
	$(GO_TASK) --testsuite

lint:
	$(GO_TASK) --lint-only

vet: lint

package:
	$(GO_TASK) --all-pkg

clean:
	$(GO_TASK) --clean
