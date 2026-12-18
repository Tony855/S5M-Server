#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
SCRIPT="$ROOT/scripts/deploy-s5m-agent.sh"
grep -Fq '  echo "  1. 选择 Agent 镜像（SmartDNS / No-SmartDNS）"' "$SCRIPT"
grep -Fq '  echo "  11. 拉取最新正式版双镜像并更新当前镜像配置（不重启）"' "$SCRIPT"
grep -Fq '      1) change_image || warn "镜像选择失败" ;;' "$SCRIPT"
grep -Fq '      11) do_pull || warn "最新正式版双镜像拉取/配置更新失败" ;;' "$SCRIPT"
grep -Fq "do_pull() {" "$SCRIPT"
grep -Fq "pull_latest_release_image_pair" "$SCRIPT"
! grep -Fq 'do_pull_no_smartdns' "$SCRIPT"
! grep -Eq '^[[:space:]]*20\)' "$SCRIPT"
[[ "$(grep -Ec '^[[:space:]]*11\)' "$SCRIPT")" -eq 1 ]]
[[ "$(grep -Ec '拉取最新正式版' "$SCRIPT")" -eq 1 ]]
grep -Fq '仅拉取镜像不会重启容器；如需应用更新，请执行“1) 重新部署”' "$SCRIPT"
grep -Fq 'S5M_HOSTNAME="${S5M_HOSTNAME:-$(hostname)}"' "$SCRIPT"
grep -Fq -- '-e "S5M_HOSTNAME=${S5M_HOSTNAME}"' "$SCRIPT"
echo "deploy-s5m-agent latest image menu contract tests passed"
