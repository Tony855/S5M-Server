#!/usr/bin/env bash
# Shared, non-disruptive export of the image used by the current Agent container.
# This file is sourced by deploy-s5m-agent.sh in both S5M repositories.

s5m_export_agent_image() {
  local container_name="${1:-s5m-agent}"
  local destination="${2:-${S5M_EXPORT_PATH:-}}"
  local image_id image_meta architecture os image_size save_ref tag metadata source revision expected_source legacy_source
  local parent available required temp checksum

  command -v docker >/dev/null 2>&1 || { printf '[S5M-Agent][ERROR] Docker 不可用\n' >&2; return 1; }
  docker container inspect "$container_name" >/dev/null 2>&1 || {
    printf '[S5M-Agent][ERROR] Agent 容器不存在，无法确定当前运行镜像：%s\n' "$container_name" >&2
    return 1
  }

  image_id="$(docker container inspect --format '{{.Image}}' "$container_name")" || return 1
  [[ "$image_id" =~ ^sha256:[0-9a-f]{64}$ ]] || {
    printf '[S5M-Agent][ERROR] 容器返回无效镜像 ID：%s\n' "$image_id" >&2
    return 1
  }

  image_meta="$(docker image inspect --format '{{.Architecture}}|{{.Os}}|{{.Size}}' "$image_id")" || {
    printf '[S5M-Agent][ERROR] 当前容器镜像在本地不存在：%s\n' "$image_id" >&2
    return 1
  }
  IFS='|' read -r architecture os image_size <<< "$image_meta"
  [[ "$architecture" =~ ^[A-Za-z0-9_]+$ && "$os" =~ ^[A-Za-z0-9_]+$ && "$image_size" =~ ^[0-9]+$ ]] || {
    printf '[S5M-Agent][ERROR] 镜像平台或大小元数据无效\n' >&2
    return 1
  }

  metadata="$(docker image inspect --format '{{ index .Config.Labels "org.opencontainers.image.source" }}|{{ index .Config.Labels "org.opencontainers.image.revision" }}' "$image_id")" || return 1
  source="${metadata%%|*}"
  revision="${metadata#*|}"
  expected_source="${S5M_OFFICIAL_IMAGE_SOURCE:-https://github.com/Tony855/S5M-Server}"
  legacy_source="${S5M_LEGACY_IMAGE_SOURCE:-https://github.com/Tony855/S5M-Master}"
  [[ ( "$source" == "$expected_source" || "$source" == "$legacy_source" ) && "$revision" =~ ^[0-9a-f]{40}([0-9a-f]{24})?$ ]] || {
    printf '[S5M-Agent][ERROR] 当前镜像 OCI 来源或 revision 校验失败，拒绝导出（期望来源：%s）\n' "$expected_source" >&2
    return 1
  }

  save_ref="$image_id"
  while IFS= read -r tag; do
    case "$tag" in
      ghcr.io/tony855/s5m-master-agent-smartdns:*|ghcr.io/tony855/s5m-master-agent-no-smartdns:*|\
      ghcr.io/tony855/s5m-agent-smartdns:*|ghcr.io/tony855/s5m-agent-no-smartdns:*) ;;
      *) continue ;;
    esac
    if [[ "$(docker image inspect --format '{{.Id}}' "$tag" 2>/dev/null)" == "$image_id" ]]; then
      save_ref="$tag"
      break
    fi
  done < <(docker image inspect --format '{{range .RepoTags}}{{println .}}{{end}}' "$image_id")

  if [[ -z "$destination" ]]; then
    destination="exports/s5m-agent-${architecture}-$(date +%Y%m%d-%H%M%S).tar"
    if [[ -t 0 ]]; then
      read -r -p "导出文件路径 [${destination}]: " input_path || return 1
      [[ -n "$input_path" ]] && destination="$input_path"
    fi
  fi
  [[ "$destination" == /* ]] || destination="$PWD/$destination"
  parent="$(dirname -- "$destination")"
  if [[ ! -d "$parent" ]]; then install -d -m 0750 -- "$parent" || return 1; fi
  [[ ! -L "$parent" && -d "$parent" ]] || {
    printf '[S5M-Agent][ERROR] 导出目录不安全：%s\n' "$parent" >&2
    return 1
  }
  [[ ! -L "$destination" ]] || {
    printf '[S5M-Agent][ERROR] 导出目标不能是符号链接：%s\n' "$destination" >&2
    return 1
  }
  [[ ! -d "$destination" ]] || {
    printf '[S5M-Agent][ERROR] 导出目标不能是目录：%s\\n' "$destination" >&2
    return 1
  }
  if [[ -e "$destination" ]]; then
    if [[ -t 0 ]]; then
      read -r -p "文件已存在，是否覆盖？[y/N]: " answer || return 1
      [[ "$answer" =~ ^[Yy]$ ]] || return 1
    else
      printf '[S5M-Agent][ERROR] 导出文件已存在：%s\n' "$destination" >&2
      return 1
    fi
  fi

  available="$(df -PB1 "$parent" | awk 'NR==2 {print $4}')" || return 1
  [[ "$available" =~ ^[0-9]+$ ]] || {
    printf '[S5M-Agent][ERROR] 无法读取导出目录剩余空间\n' >&2
    return 1
  }
  required=$((image_size + image_size / 10 + 67108864))
  (( available >= required )) || {
    printf '[S5M-Agent][ERROR] 磁盘空间不足：需要约 %s bytes，可用 %s bytes\n' "$required" "$available" >&2
    return 1
  }

  temp="$(mktemp "$parent/.s5m-agent-image-export.XXXXXX")" || return 1
  # Save by immutable image ID; a mutable tag is display metadata only.
  if ! docker image save --output "$temp" "$image_id"; then
    rm -f -- "$temp"
    printf '[S5M-Agent][ERROR] Docker 镜像导出失败\n' >&2
    return 1
  fi
  if [[ ! -s "$temp" ]] || ! tar -tf "$temp" | grep -Fx 'manifest.json' >/dev/null; then
    rm -f -- "$temp"
    printf '[S5M-Agent][ERROR] 导出归档校验失败（缺少 manifest.json）\n' >&2
    return 1
  fi
  chmod 0640 "$temp" || { rm -f -- "$temp"; return 1; }
  mv -f -- "$temp" "$destination" || { rm -f -- "$temp"; return 1; }
  checksum="$(sha256sum "$destination" | awk '{print $1}')" || return 1

  printf '[S5M-Agent] 镜像导出成功\n'
  printf '  容器：%s\n  镜像 ID：%s\n  镜像标签：%s\n  平台：%s/%s\n  大小：%s bytes\n  文件：%s\n  SHA256：%s\n' \
    "$container_name" "$image_id" "$save_ref" "$os" "$architecture" "$image_size" "$destination" "$checksum"
  printf '  导入命令：docker load -i %q\\n' "$destination"
}
