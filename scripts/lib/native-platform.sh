#!/usr/bin/env bash
# Native installer platform helpers shared by supported Debian/Ubuntu releases.
set -Eeuo pipefail

s5m_native_os_supported() {
  local id="${1:-}" version="${2:-}"
  case "${id}:${version}" in
    debian:13|ubuntu:22.04|ubuntu:24.04|ubuntu:26.04) return 0 ;;
    *) return 1 ;;
  esac
}

s5m_native_validate_os() {
  [[ -r /etc/os-release ]] || die "无法识别系统。"
  # shellcheck disable=SC1091
  . /etc/os-release
  if ! s5m_native_os_supported "${ID:-}" "${VERSION_ID:-}"; then
    die "原生安装支持 Debian 13、Ubuntu 22.04/24.04/26.04；当前系统：${PRETTY_NAME:-unknown}。"
  fi
  case "${ID}" in
    debian) [[ "${VERSION_CODENAME:-}" == trixie ]] || die "Debian 13 必须使用 Trixie。";;
    ubuntu)
      case "${VERSION_ID}" in
        22.04) [[ "${VERSION_CODENAME:-}" == jammy ]] || die "Ubuntu 22.04 发行代号异常。";;
        24.04) [[ "${VERSION_CODENAME:-}" == noble ]] || die "Ubuntu 24.04 发行代号异常。";;
        26.04) [[ "${VERSION_CODENAME:-}" == resolute ]] || die "Ubuntu 26.04 发行代号异常。";;
      esac
      ;;
  esac
}

s5m_native_configure_pgdg() {
  local setup=/usr/share/postgresql-common/pgdg/apt.postgresql.org.sh
  local policy
  local postgres_version=17
  [[ "$postgres_version" == 17 ]] || die "当前安装器仅支持 PostgreSQL 17。"
  # Use the PostgreSQL project's maintained setup helper instead of maintaining
  # signing-key download, conversion, and repository metadata ourselves.
  DEBIAN_FRONTEND=noninteractive apt-get install -y postgresql-common
  [[ -x "$setup" ]] || die "postgresql-common 未提供 PGDG 官方配置脚本。"

  # Remove only the legacy source file created by earlier S5M installer builds.
  rm -f /etc/apt/sources.list.d/s5m-pgdg.sources
  if ! "$setup" -y; then
    die "PostgreSQL PGDG 官方仓库配置脚本执行失败。"
  fi
  # Older supported Ubuntu releases may leave the helper-managed keyring
  # unreadable to apt's unprivileged _apt user. Keep the official key, but
  # ensure its public keyring is world-readable as required by apt.
  local pgdg_keyring=/etc/apt/trusted.gpg.d/apt.postgresql.org.gpg
  if [[ -f "$pgdg_keyring" ]]; then
    chmod 0644 "$pgdg_keyring" || die "无法设置 PostgreSQL PGDG 公钥文件读取权限。"
  fi
  apt-get update

  policy="$(apt-cache policy postgresql-${postgres_version} 2>/dev/null || true)"
  grep -qE '^ *Candidate: [^ (]' <<<"$policy" || die "PGDG 仓库未提供 PostgreSQL ${postgres_version}；停止安装，未初始化数据库。"
  grep -q 'apt.postgresql.org' <<<"$policy" || die "PostgreSQL ${postgres_version} 候选版本并非来自 PGDG；拒绝继续安装。"
}

s5m_native_install_go() {
  local version
  if command -v go >/dev/null 2>&1 && go version | grep -Eq 'go1\.(2[3-9]|[3-9][0-9])'; then
    return 0
  fi
  # Older Ubuntu LTS releases ship an older golang-go default. Install the
  # newest versioned toolchain available while keeping it isolated from /usr/bin/go.
  for version in 1.26 1.25 1.24 1.23; do
    if apt-cache show "golang-${version}-go" >/dev/null 2>&1; then
      DEBIAN_FRONTEND=noninteractive apt-get install -y "golang-${version}-go"
      export PATH="/usr/lib/go-${version}/bin:$PATH"
      go version | grep -Eq 'go1\.(2[3-9]|[3-9][0-9])' || continue
      return 0
    fi
  done
  if command -v go >/dev/null 2>&1 && go version | grep -Eq 'go1\.(2[3-9]|[3-9][0-9])'; then
    return 0
  fi
  die "需要 Go 1.23 或更高版本；当前发行版仓库未提供兼容工具链。"
}
