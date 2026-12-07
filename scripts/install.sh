#!/usr/bin/env bash
set -Eeuo pipefail

LOG_PREFIX="[S5M]"
log_info()    { printf "%s [INFO]  %s\n" "$LOG_PREFIX" "$*"; }
log_success() { printf "%s [OK]    %s\n" "$LOG_PREFIX" "$*"; }
log_error()   { printf "%s [ERROR] %s\n" "$LOG_PREFIX" "$*" >&2; }
die()         { log_error "$1"; exit "${2:-1}"; }

REPO_URL="https://github.com/Tony855/S5M-Server.git"
INSTALL_REF="${S5M_INSTALL_REF:-main}"
REPO_DIR="/root/S5M-Server"
INSTALLER="$REPO_DIR/scripts/install-server.sh"

[[ $EUID -eq 0 ]] || die "需要 root 权限。请执行：sudo env S5M_INSTALL_REF=main bash scripts/install.sh"
[[ -n "$INSTALL_REF" && "$INSTALL_REF" != -* && "$INSTALL_REF" != *[[:space:]]* ]] ||
  die "S5M_INSTALL_REF 无效；请使用分支名、正式 tag 或完整 commit SHA。"
if ! command -v git >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq || die "apt-get update 失败，无法安装 Git。"
  apt-get install -y -qq git ca-certificates curl >/dev/null || die "Git/CA 证书安装失败。"
fi

if [[ "$INSTALL_REF" =~ ^[0-9a-fA-F]{40}([0-9a-fA-F]{24})?$ ]]; then
  : # Full immutable commit SHA.
elif git check-ref-format --branch "$INSTALL_REF" >/dev/null 2>&1; then
  : # Branch name (for example: main or release/stable).
elif git check-ref-format "refs/tags/$INSTALL_REF" >/dev/null 2>&1; then
  : # Tag name.
else
  die "S5M_INSTALL_REF 格式无效：$INSTALL_REF"
fi

if [[ ! -e "$REPO_DIR" ]]; then
  log_info "首次获取 S5M-Server 安装源：${REPO_URL}（ref: ${INSTALL_REF}）"
  install -d -m 0755 "$REPO_DIR"
  git -C "$REPO_DIR" init -q ||
    die "初始化安装源目录失败。"
  git -C "$REPO_DIR" remote add origin "$REPO_URL" ||
    die "配置安装源 origin 失败。"
else
  [[ -d "$REPO_DIR/.git" ]] ||
    die "$REPO_DIR 已存在但不是 Git 仓库；为避免覆盖现有文件，停止安装。"

  origin_url="$(git -C "$REPO_DIR" remote get-url origin 2>/dev/null || true)"
  case "$origin_url" in
    "$REPO_URL"|"https://github.com/Tony855/S5M-Server") ;;
    *) die "$REPO_DIR 的 origin 不匹配（${origin_url:-未配置}），拒绝切换仓库。" ;;
  esac

  [[ -z "$(git -C "$REPO_DIR" status --porcelain)" ]] ||
    die "$REPO_DIR 存在未提交修改；为避免覆盖本地代码，停止更新。"
fi

log_info "获取指定安装版本..."
git -C "$REPO_DIR" fetch --force --no-tags origin "$INSTALL_REF" ||
  die "获取安装版本失败：$INSTALL_REF"
resolved_sha="$(git -C "$REPO_DIR" rev-parse --verify 'FETCH_HEAD^{commit}' 2>/dev/null)" ||
  die "安装引用未解析为有效 commit：$INSTALL_REF"
git -C "$REPO_DIR" checkout --detach --force "$resolved_sha" ||
  die "切换到指定安装版本失败：$resolved_sha"

[[ -s "$INSTALLER" ]] || die "缺少主控安装程序：$INSTALLER"
[[ -s "$REPO_DIR/server/main.go" && -s "$REPO_DIR/server/go.mod" ]] ||
  die "仓库缺少 server/ 主控源码，拒绝执行安装。"

log_success "安装版本：${INSTALL_REF}（${resolved_sha}）"
log_info "开始安装 S5M-Server 主控；不会安装 Agent 镜像、SmartDNS 容器或 Docker。"
log_info "源码目录：$REPO_DIR/server"
log_info "运行目录：/opt/S5M-Server（仅部署主控二进制及必要运行状态文件）"

exec bash "$INSTALLER" "$@"
