#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
SCRIPT="$ROOT/scripts/deploy-s5m-agent.sh"
grep -Fq '  echo "  1. 选择 Agent 镜像（SmartDNS / No-SmartDNS）"' "$SCRIPT"
grep -Fq '  echo "  11. 拉取最新正式版并更新镜像配置（不重启）"' "$SCRIPT"
grep -Fq '      1) change_image || warn "镜像选择失败" ;;' "$SCRIPT"
grep -Fq '      11) do_pull || warn "最新正式版镜像同步失败" ;;' "$SCRIPT"
grep -Fq "do_pull() {" "$SCRIPT"
grep -Fq "pull_latest_release_image_pair" "$SCRIPT"
echo "deploy-s5m-agent latest release menu test passed"

grep -Fq 'S5M_HOSTNAME="${S5M_HOSTNAME:-$(hostname)}"' "$SCRIPT"
grep -Fq "printf 'S5M_HOSTNAME=%q\\n' \"\$S5M_HOSTNAME\"" "$SCRIPT"
grep -Fq -- '-e "S5M_HOSTNAME=${S5M_HOSTNAME}"' "$SCRIPT"
