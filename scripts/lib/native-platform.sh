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
  local key=/usr/share/postgresql-common/pgdg/apt.postgresql.org.gpg
  local key_tmp keyring_tmp fingerprint
  install -d -o root -g root -m 0755 /usr/share/postgresql-common/pgdg
  key_tmp="$(mktemp)"
  keyring_tmp="$(mktemp "${key}.XXXXXX")"
  if ! curl -fsSL --retry 3 https://www.postgresql.org/media/keys/ACCC4CF8.asc -o "$key_tmp"; then
    rm -f "$key_tmp" "$keyring_tmp"
    die "无法下载 PostgreSQL PGDG 官方签名密钥。"
  fi
  fingerprint="$(gpg --show-keys --with-colons "$key_tmp" 2>/dev/null | awk -F: '$1 == "fpr" {print $10; exit}')"
  if [[ "$fingerprint" != B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8 ]]; then
    rm -f "$key_tmp" "$keyring_tmp"
    die "PostgreSQL PGDG 签名密钥指纹不匹配；拒绝信任该软件源。"
  fi
  if ! gpg --batch --yes --dearmor --output "$keyring_tmp" "$key_tmp"; then
    rm -f "$key_tmp" "$keyring_tmp"
    die "无法将 PostgreSQL PGDG 密钥转换为 APT keyring。"
  fi
  install -o root -g root -m 0644 "$keyring_tmp" "$key"
  rm -f "$key_tmp" "$keyring_tmp"

  cat > /etc/apt/sources.list.d/s5m-pgdg.sources <<EOF
Types: deb
URIs: https://apt.postgresql.org/pub/repos/apt
Suites: ${VERSION_CODENAME}-pgdg
Architectures: $(dpkg --print-architecture)
Components: main
Signed-By: $key
EOF
  apt-get update
  if apt-cache policy postgresql-17 | grep -q 'Candidate: (none)'; then
    die "PGDG 仓库未提供 PostgreSQL 17；停止安装，未初始化数据库。"
  fi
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
