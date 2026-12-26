#!/usr/bin/env bash
# Run the public Docker evaluation labs on loopback only.
#
# Usage: evals/labs/public_labs.sh up|down|status
#
# Starts VAmPI and OWASP Juice Shop bound to 127.0.0.1 with clear, dedicated
# container names. It never touches any container it did not create.
#
# Ports (override with env vars):
#   VAMPI_PORT  default 15000  -> container 5000
#   JUICY_PORT  default 13000  -> container 3000
set -eu

VAMPI_NAME="kaiken-eval-vampi"
JUICE_NAME="kaiken-eval-juice"
VAMPI_PORT="${VAMPI_PORT:-15000}"
JUICY_PORT="${JUICY_PORT:-13000}"
VAMPI_IMAGE="erev0s/vampi:latest"
JUICE_IMAGE="bkimminich/juice-shop:latest"

need_docker() {
  if ! command -v docker >/dev/null 2>&1; then
    echo "docker is not installed or not on PATH" >&2
    exit 1
  fi
}

wait_ready() {
  # wait_ready <url> <name>
  url="$1"; name="$2"
  echo "waiting for $name at $url ..."
  for _ in $(seq 1 60); do
    if curl -fsS -o /dev/null "$url" 2>/dev/null; then
      echo "$name is ready"
      return 0
    fi
    sleep 2
  done
  echo "timed out waiting for $name at $url" >&2
  return 1
}

up() {
  need_docker
  # VAmPI in vulnerable mode, seeded.
  if [ -z "$(docker ps -q -f "name=^${VAMPI_NAME}$")" ]; then
    docker rm -f "$VAMPI_NAME" >/dev/null 2>&1 || true
    docker run -d --name "$VAMPI_NAME" \
      -p "127.0.0.1:${VAMPI_PORT}:5000" \
      -e vulnerable=1 -e tokentimetolive=3600 \
      "$VAMPI_IMAGE" >/dev/null
    wait_ready "http://127.0.0.1:${VAMPI_PORT}/" "$VAMPI_NAME"
    # Seed the database so the debug and user endpoints return data.
    curl -fsS -o /dev/null "http://127.0.0.1:${VAMPI_PORT}/createdb" || true
    echo "VAmPI database seeded (GET /createdb)"
  else
    echo "$VAMPI_NAME already running"
  fi
  # Juice Shop.
  if [ -z "$(docker ps -q -f "name=^${JUICE_NAME}$")" ]; then
    docker rm -f "$JUICE_NAME" >/dev/null 2>&1 || true
    docker run -d --name "$JUICE_NAME" \
      -p "127.0.0.1:${JUICY_PORT}:3000" \
      "$JUICE_IMAGE" >/dev/null
    wait_ready "http://127.0.0.1:${JUICY_PORT}/" "$JUICE_NAME"
  else
    echo "$JUICE_NAME already running"
  fi
  echo "VAmPI:      http://127.0.0.1:${VAMPI_PORT}"
  echo "Juice Shop: http://127.0.0.1:${JUICY_PORT}"
}

down() {
  need_docker
  docker rm -f "$VAMPI_NAME" >/dev/null 2>&1 || true
  docker rm -f "$JUICE_NAME" >/dev/null 2>&1 || true
  echo "stopped $VAMPI_NAME and $JUICE_NAME (other containers untouched)"
}

status() {
  need_docker
  docker ps -a --filter "name=^${VAMPI_NAME}$" --filter "name=^${JUICE_NAME}$" \
    --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"
}

case "${1:-}" in
  up) up ;;
  down) down ;;
  status) status ;;
  *)
    echo "usage: $0 up|down|status" >&2
    exit 2
    ;;
esac
