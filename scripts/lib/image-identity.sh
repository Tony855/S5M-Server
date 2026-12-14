#!/usr/bin/env bash
# Shared OCI identity checks for both supported Agent deployment entry points.
# This intentionally accepts only the two canonical GHCR packages from this repo.
S5M_OFFICIAL_IMAGE_SOURCE="https://github.com/Tony855/S5M-Server"


# Resolve a mutable image reference to its immutable local Docker image ID.
# Both Agent deployment entry points use this before touching the existing container.
s5m_resolve_image_id() {
  local image_ref="${1:-}" image_id
  if [[ -z "$image_ref" ]]; then
    printf '[S5M-Agent][ERROR] 缺少待固定的镜像引用。\\n' >&2
    return 1
  fi
  image_id="$(docker image inspect --format '{{.Id}}' "$image_ref")" || {
    printf '[S5M-Agent][ERROR] 无法解析本地镜像 ID：%s\\n' "$image_ref" >&2
    return 1
  }
  [[ "$image_id" =~ ^sha256:[0-9a-f]{64}$ ]] || {
    printf '[S5M-Agent][ERROR] Docker 返回了无效的镜像 ID：%s\\n' "$image_id" >&2
    return 1
  }
  printf '%s\\n' "$image_id"
}

s5m_validate_image_identity() {
  local image_ref="${1:-}" variant="${2:-any}" metadata source revision repository
  case "$image_ref" in
    ghcr.io/tony855/s5m-agent-smartdns:*) repository="smartdns" ;;
    ghcr.io/tony855/s5m-agent-no-smartdns:*) repository="no-smartdns" ;;
    *)
      printf '[S5M-Agent][ERROR] 拒绝非官方镜像仓库：%s\n' "$image_ref" >&2
      return 1
      ;;
  esac
  if [[ "$image_ref" == *"@"* || ! "$image_ref" =~ ^ghcr\.io/tony855/s5m-agent-(smartdns|no-smartdns):[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$ ]]; then
    printf '[S5M-Agent][ERROR] 镜像引用格式不合法：%s\n' "$image_ref" >&2
    return 1
  fi
  if [[ "$variant" != "any" && "$repository" != "$variant" ]]; then
    printf '[S5M-Agent][ERROR] 镜像类型不匹配：要求 %s，实际 %s\n' "$variant" "$repository" >&2
    return 1
  fi
  metadata="$(docker image inspect --format '{{ index .Config.Labels "org.opencontainers.image.source" }}|{{ index .Config.Labels "org.opencontainers.image.revision" }}' "$image_ref" 2>/dev/null)" || {
    printf '[S5M-Agent][ERROR] 无法读取镜像 OCI 身份标签：%s\n' "$image_ref" >&2
    return 1
  }
  source="${metadata%%|*}"
  revision="${metadata#*|}"
  if [[ "$source" != "$S5M_OFFICIAL_IMAGE_SOURCE" ]]; then
    printf '[S5M-Agent][ERROR] 镜像来源不匹配：%s（source=%s）\n' "$image_ref" "$source" >&2
    return 1
  fi
  if [[ ! "$revision" =~ ^[0-9a-f]{40}([0-9a-f]{24})?$ ]]; then
    printf '[S5M-Agent][ERROR] 镜像 revision 缺失或格式无效：%s（revision=%s）\n' "$image_ref" "$revision" >&2
    return 1
  fi
  printf '[S5M-Agent] 镜像身份验证通过：%s（%s）\n' "$image_ref" "$revision"
}
