BUILD_GO ?= ../../private/devops/build_tasks/build_go.sh
GO_TASK  := bash $(BUILD_GO)

.PHONY: all build build-windows build-all test vet lint e2e package clean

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

e2e:
	CREDSSP_INSECURE=$${CREDSSP_INSECURE:-1} bash scripts/e2e_winrm.sh

package:
	$(GO_TASK) --all-pkg

clean:
	$(GO_TASK) --clean
