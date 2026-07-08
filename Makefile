# KubeGuard Makefile
# Simplified K8s + eBPF runtime security

BIN_DIR := bin
CMD_DIR := cmd/kubeguard

# Go build settings
GO ?= go
GOFLAGS ?= -v

# BPF build settings
CLANG ?= clang
BPF_CFLAGS := -O2 -g -target bpf -D__TARGET_ARCH_x86
BPF_DIR := bpf

.PHONY: all
all: generate build

# ============================================================
# BPF: compile eBPF programs using bpf2go (go generate)
# ============================================================
.PHONY: generate
generate:
	@echo "Generating eBPF bindings..."
	cd pkg/monitor && $(GO) generate ./...
	cd pkg/enforcer && $(GO) generate ./...

# ============================================================
# Build Go binary
# ============================================================
.PHONY: build
build:
	@echo "Building KubeGuard..."
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 $(GO) build $(GOFLAGS) -o $(BIN_DIR)/kubeguard ./cmd/kubeguard/

# ============================================================
# Build for Linux (cross-compile if needed)
# ============================================================
.PHONY: build-linux
build-linux:
	@echo "Building KubeGuard for Linux amd64..."
	@mkdir -p $(BIN_DIR)
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 $(GO) build -ldflags="-s -w" -o $(BIN_DIR)/kubeguard ./cmd/kubeguard/

# ============================================================
# Docker
# ============================================================
.PHONY: docker
docker:
	docker build -t kubeguard:latest .

# ============================================================
# Test
# ============================================================
.PHONY: test
test:
	$(GO) test -v -race ./...

# ============================================================
# Lint
# ============================================================
.PHONY: lint
lint:
	golangci-lint run ./...

# ============================================================
# Clean
# ============================================================
.PHONY: clean
clean:
	rm -rf $(BIN_DIR)
	rm -f pkg/monitor/monitor_bpfel_*.go pkg/monitor/monitor_bpfeb_*.go
	rm -f pkg/monitor/monitor_bpfel.o pkg/monitor/monitor_bpfeb.o
	rm -f pkg/enforcer/enforcer_bpfel_*.go pkg/enforcer/enforcer_bpfeb_*.go
	rm -f pkg/enforcer/enforcer_bpfel.o pkg/enforcer/enforcer_bpfeb.o

# ============================================================
# Help
# ============================================================
.PHONY: help
help:
	@echo "KubeGuard - Simplified K8s + eBPF Runtime Security"
	@echo ""
	@echo "Targets:"
	@echo "  all          - Generate BPF bindings and build binary (default)"
	@echo "  generate     - Generate eBPF Go bindings via bpf2go"
	@echo "  build        - Build KubeGuard Go binary"
	@echo "  build-linux  - Cross-compile for Linux amd64"
	@echo "  docker       - Build Docker image"
	@echo "  test         - Run all tests"
	@echo "  lint         - Run linter"
	@echo "  clean        - Remove build artifacts"
	@echo "  help         - Show this help"
