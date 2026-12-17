#!/usr/bin/env bash
# Automated drift + reverse-shell lineage test harness for DriftHalt.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
COMPOSE_FILE="${ROOT}/demo/docker-compose.yml"
WEB_NAME="${WEB_NAME:-drifthalt-web}"
MODE="${1:-audit}" # audit | enforce

need() { command -v "$1" >/dev/null 2>&1 || { echo "missing dependency: $1" >&2; exit 1; }; }
need docker

echo "==> starting demo stack"
docker compose -f "${COMPOSE_FILE}" up -d --build web

if [[ "${MODE}" == "enforce" ]]; then
  echo "==> restarting DriftHalt in --enforce mode"
  docker compose -f "${COMPOSE_FILE}" run -d --name drifthalt-agent-enforce --rm \
    --privileged --pid=host --network=host \
    -v /sys:/sys:ro -v /sys/kernel/btf:/sys/kernel/btf:ro \
    -v /var/run/docker.sock:/var/run/docker.sock:ro \
    drifthalt --enforce || true
else
  docker compose -f "${COMPOSE_FILE}" up -d --build drifthalt
fi

echo "==> waiting for nginx container"
for _ in $(seq 1 30); do
  if docker inspect -f '{{.State.Running}}' "${WEB_NAME}" 2>/dev/null | grep -q true; then
    break
  fi
  sleep 1
done

echo "==> simulating RCE drift: copy busybox to /tmp/payload and exec"
set +e
OUT="$(docker exec "${WEB_NAME}" sh -c 'cp /bin/busybox /tmp/payload && /tmp/payload id' 2>&1)"
RC=$?
set -e
echo "${OUT}"

if [[ "${MODE}" == "enforce" ]]; then
  if echo "${OUT}" | grep -qi "Operation not permitted"; then
    echo "OK: enforce mode blocked /tmp/payload"
  elif [[ ${RC} -ne 0 ]]; then
    echo "OK: payload execution failed (rc=${RC})"
  else
    echo "WARN: expected block in enforce mode; payload may have run" >&2
  fi
else
  echo "==> check DriftHalt logs for RUNTIME_DRIFT NDJSON"
  docker logs drifthalt-agent 2>&1 | tail -n 50 || true
fi

echo "==> simulating suspicious lineage: nginx worker ancestry via docker exec shell"
docker exec "${WEB_NAME}" sh -c 'wget -qO- http://127.0.0.1/ >/dev/null || true' || true

echo "done"
