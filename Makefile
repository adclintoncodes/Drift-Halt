APP       := drifthalt
BPFTOOL   ?= $(firstword $(wildcard /usr/lib/linux-tools/*/bpftool) $(shell command -v bpftool 2>/dev/null))
CLANG     ?= clang
GO        ?= go
PREFIX    ?= /usr/local

.PHONY: all generate vmlinux build test clean release demo deps

all: build

deps:
	$(GO) mod tidy
	$(GO) install github.com/cilium/ebpf/cmd/bpf2go@v0.17.3

vmlinux: bpf/headers/vmlinux.h

bpf/headers/vmlinux.h:
	@mkdir -p bpf/headers
	@if [ -z "$(BPFTOOL)" ]; then echo "bpftool not found"; exit 1; fi
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

generate: bpf/headers/vmlinux.h
	cd internal/bpf && $(GO) generate

build: generate
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags="-s -w" -o bin/$(APP) ./cmd/drifthalt

test:
	$(GO) test ./...

clean:
	rm -rf bin/
	rm -f internal/bpf/probe_bpfel.go internal/bpf/probe_bpfeb.go
	rm -f internal/bpf/probe_bpfel.o internal/bpf/probe_bpfeb.o

release: clean build
	@echo "built bin/$(APP)"

demo:
	@echo "See demo/docker-compose.yml and demo/simulate_attack.sh"
	@test -x demo/simulate_attack.sh && demo/simulate_attack.sh || true

install: build
	install -m 0755 bin/$(APP) $(PREFIX)/bin/$(APP)
