#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
MODE="native"
case "${1:-}" in
  --mode)
    [[ $# -ge 2 ]] || { echo "用法：$0 [--mode native|docker]" >&2; exit 2; }
    MODE="$2"
    shift 2
    ;;
  --mode=*)
    MODE="${1#*=}"
    shift
    ;;
esac
[[ $# -eq 0 ]] || { echo "不支持的位置参数：$*" >&2; exit 2; }

case "$MODE" in
  native) INSTALLER="$SCRIPT_DIR/install-server-native.sh" ;;
  docker) INSTALLER="$SCRIPT_DIR/install-server-compose.sh" ;;
  *) echo "部署模式只能是 native 或 docker。" >&2; exit 2 ;;
esac

STARTED_AT=$SECONDS
printf '\n============================================================\n'
printf '[S5M-Server][INSTALL] 开始部署，模式：%s\n' "$MODE"
printf '[S5M-Server][INSTALL] 安装脚本：%s\n' "$INSTALLER"
printf '============================================================\n'

# Do not use exec here: this parent process owns the final, reliable
# success/failure summary and propagates the child installer exit code.
if bash "$INSTALLER"; then
  STATUS=0
else
  STATUS=$?
fi

ELAPSED=$((SECONDS - STARTED_AT))
printf '\n============================================================\n'
if (( STATUS == 0 )); then
  printf '[S5M-Server][RESULT] 安装成功\n'
else
  printf '[S5M-Server][RESULT] 安装失败\n'
fi
printf '[S5M-Server][RESULT] 部署模式：%s\n' "$MODE"
printf '[S5M-Server][RESULT] 退出代码：%s\n' "$STATUS"
printf '[S5M-Server][RESULT] 总耗时：%s 秒\n' "$ELAPSED"
if (( STATUS == 0 )); then
  printf '[S5M-Server][RESULT] 安装阶段已自动检查后端、数据库、首页和前端静态资源；已配置域名时同时检查公网 HTTPS。\\n'
else
  printf '[S5M-Server][RESULT] 请根据上方 [ERROR] 日志排查；不要删除数据库、数据卷或备份后盲目重装。\n' >&2
fi
printf '============================================================\n'
exit "$STATUS"
