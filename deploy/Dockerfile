# Build stage: compile DriftHalt with embedded eBPF bytecode.
FROM golang:1.22-bookworm AS build

RUN apt-get update && apt-get install -y --no-install-recommends \
    clang llvm libbpf-dev linux-tools-generic make ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .

# Prefer host-generated vmlinux.h already in the tree; regenerate when BTF exists.
RUN make build || (make vmlinux && make build)

# Runtime: distroless static binary (privileged DaemonSet supplies kernel access).
FROM gcr.io/distroless/static-debian12
COPY --from=build /src/bin/drifthalt /drifthalt
ENTRYPOINT ["/drifthalt"]
