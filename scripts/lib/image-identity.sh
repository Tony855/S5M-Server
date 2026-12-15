#!/usr/bin/env bash
# Shared OCI identity checks for both supported Agent deployment entry points.
# This intentionally accepts only the two canonical GHCR packages from this repo.
S5M_OFFICIAL_IMAGE_SOURCE="https://github.com/Tony855/S5M-Server"


# Resolve a mutable image reference to its immutable local Docker image ID.
# Both Agent deployment entry points use this before touching the existing container.
s5m_resolve_image_id() {
  local image_ref="${1:-}" image_id
  if [[ -z "$image_ref" ]]; then
    printf '[S5M-Agent][ERROR] 缺少待固定的镜像引用。\n' >&2
    return 1
  fi
  image_id="$(docker image inspect --format '{{.Id}}' "$image_ref")" || {
    printf '[S5M-Agent][ERROR] 无法解析本地镜像 ID：%s\n' "$image_ref" >&2
    return 1
  }
  [[ "$image_id" =~ ^sha256:[0-9a-f]{64}$ ]] || {
    printf '[S5M-Agent][ERROR] Docker 返回了无效的镜像 ID：%s\n' "$image_id" >&2
    return 1
  }
  printf '%s\n' "$image_id"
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

# Validate that optional per-client DNS ports are loopback-only before routed attach.
s5m_validate_ingress_port_publication() {
  local container_name="\${1:-}" ipv6="\${2:-0}"
  [[ -n "$container_name" && ( "$ipv6" == "0" || "$ipv6" == "1" ) ]] || {
    printf '[S5M-Agent][ERROR] per-client ingress 校验参数无效。\n' >&2
    return 2
  }
  python3 - "$container_name" "$ipv6" <<'PY'
import json, subprocess, sys
name, ipv6 = sys.argv[1], sys.argv[2] == "1"
try:
    item = json.loads(subprocess.check_output(["docker", "inspect", name], text=True))[0]
    ports = item.get("NetworkSettings", {}).get("Ports") or {}
    for proto in ("udp", "tcp"):
        entries = ports.get(f"6055/{proto}") or []
        expected = 2 if ipv6 else 1
        if len(entries) != expected:
            raise ValueError(f"6055/{proto}: expected {expected} loopback-only mapping(s) before routed attach, got {entries}")
        v4 = [x for x in entries if x.get("HostIp") == "127.0.0.1" and str(x.get("HostPort", "")).isdigit() and 1 <= int(x["HostPort"]) <= 65535]
        if len(v4) != 1:
            raise ValueError(f"6055/{proto}: IPv4 mapping must bind only to 127.0.0.1 with an ephemeral host port")
        if ipv6:
            v6 = [x for x in entries if x.get("HostIp") == "::1" and str(x.get("HostPort", "")).isdigit() and 1 <= int(x["HostPort"]) <= 65535]
            if len(v6) != 1:
                raise ValueError(f"6055/{proto}: IPv6 mapping must bind only to ::1 with an ephemeral host port")
except Exception as exc:
    print(f"unsafe per-client DNS port publication: {exc}", file=sys.stderr)
    sys.exit(1)
PY
}
