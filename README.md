# DriftHalt

Zero-config eBPF container runtime **drift** and **process lineage** auditor.

DriftHalt is a single-binary Linux security daemon (C eBPF + Go) that watches every container `exec` from the kernel. It detects binaries dropped or compiled after container start (overlay upperdir / `memfd`) and suspicious ancestry such as a web server spawning a shell — optionally blocking them with BPF LSM.

## Features

- **Zero YAML** — sensible defaults, no policy files required
- **Single static binary** with embedded eBPF bytecode (`bpf2go` + `go:embed`)
- **KERNEL telemetry** via `sched_process_exec` + optional `lsm/bprm_check_security`
- **Container aware** — resolves cgroup → Docker/containerd metadata
- **NDJSON stdout** and optional HTTP webhook alerts
- **`--enforce`** — return `-EPERM` before drifted / memfd binaries map

## Architecture

```text
USER SPACE (Go)
  RingBuf reader → Container resolver → Drift & lineage engine → Alert sink

KERNEL SPACE (C / eBPF CO-RE)
  tp/sched/sched_process_exec  → ringbuf events
  lsm/bprm_check_security      → -EPERM when --enforce
```

## Requirements

- Linux kernel **≥ 5.8** with `CONFIG_DEBUG_INFO_BTF=y`
- For enforcement: `CONFIG_BPF_LSM=y` and `bpf` listed in `/sys/kernel/security/lsm`
- `clang`/`llvm` ≥ 14, `libbpf-dev`, `bpftool`, Go ≥ 1.22
- Root privileges at runtime; Docker socket optional for rich container metadata

```bash
sudo apt-get update && sudo apt-get install -y \
  clang llvm libbpf-dev linux-tools-common linux-tools-$(uname -r) \
  build-essential pkg-config git

ls /sys/kernel/btf/vmlinux
cat /sys/kernel/security/lsm | grep bpf
```

## Build

```bash
make deps
make build          # generates bpf2go bindings and produces bin/drifthalt
make test
```

Regenerate `bpf/headers/vmlinux.h` from the running kernel (if needed):

```bash
make vmlinux
```

## Usage

```bash
# Audit mode (default): emit NDJSON alerts to stdout
sudo ./bin/drifthalt

# Enforce mode: deny drifted/memfd execs via BPF LSM
sudo ./bin/drifthalt --enforce

# Webhook + quiet stdout
sudo ./bin/drifthalt --webhook https://hooks.example.com/drifthalt --quiet
```

### Alert example

```json
{"type":"RUNTIME_DRIFT","timestamp":"2026-12-17T09:00:00Z","pid":411,"ppid":410,"uid":0,"comm":"payload","filename":"/tmp/payload","container_id":"...","container_name":"drifthalt-web","reason":"binary present in overlay upperdir","enforced":false}
```

Alert types: `RUNTIME_DRIFT`, `SUSPICIOUS_LINEAGE`.

## Demo

```bash
# Requires Docker
chmod +x demo/simulate_attack.sh
demo/simulate_attack.sh audit
# or
demo/simulate_attack.sh enforce
```

`demo/docker-compose.yml` runs nginx:alpine beside DriftHalt. The harness drops `/tmp/payload` from busybox and expects a drift alert (or `Operation not permitted` in enforce mode).

## Kubernetes

See `deploy/daemonset.yaml` (privileged DaemonSet with `/sys` + runtime sockets mounted) and `deploy/Dockerfile`.

## Repository layout

```text
bpf/probe.c                 eBPF tracepoint + LSM
cmd/drifthalt/main.go       CLI
internal/bpf/               loader + bpf2go generated objects
internal/engine/            drift, lineage, policy
internal/runtime/           cgroup → container resolver
internal/sink/              NDJSON + webhook
deploy/                     Dockerfile + DaemonSet
demo/                       compose + attack harness
```

## Overhead

DriftHalt uses a shared `BPF_MAP_TYPE_RINGBUF` (no per-CPU perf buffers) and keeps a bounded in-memory process tree per container. Typical overhead on idle nodes stays well under a few percent CPU with tens of MiB RSS; measure on your workload with:

```bash
/usr/bin/time -v sudo ./bin/drifthalt
```

## License

Dual BSD/GPL for eBPF programs; project code intended for open use under Apache-2.0 unless otherwise noted.
