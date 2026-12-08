#!/usr/bin/env bash
set -Eeuo pipefail
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
MODE="native"
case "${1:-}" in
  --mode) [[ $# -ge 2 ]] || { echo "用法：$0 [--mode native|docker]" >&2; exit 2; }; MODE="$2"; shift 2 ;;
  --mode=*) MODE="${1#*=}"; shift ;;
esac
[[ $# -eq 0 ]] || { echo "不支持的位置参数：$*" >&2; exit 2; }
case "$MODE" in
  native) exec bash "$SCRIPT_DIR/install-server-native.sh" ;;
  docker) exec bash "$SCRIPT_DIR/install-server-compose.sh" ;;
  *) echo "部署模式只能是 native 或 docker。" >&2; exit 2 ;;
esac
