#!/usr/bin/env bash
# Preserve failed first-install artifacts for diagnosis, then remove the broken
# active unit/binary so systemd cannot repeatedly restart an unhealthy service.
s5m_rollback_failed_first_install() {
  [[ $# -eq 3 ]] || {
    echo "usage: s5m_rollback_failed_first_install BINARY UNIT RELEASE_BACKUP_DIR" >&2
    return 2
  }
  local binary="$1" unit="$2" backup_root="$3"
  local failed_dir="$backup_root/failed-first-install"
  install -d -o root -g root -m 0700 "$failed_dir" || return 1
  if [[ -f "$binary" ]]; then
    install -o root -g root -m 0700 "$binary" "$failed_dir/S5M-Server.failed" || return 1
  fi
  if [[ -f "$unit" ]]; then
    install -o root -g root -m 0600 "$unit" "$failed_dir/s5m-server.service.failed" || return 1
  fi
  systemctl stop s5m-server || return 1
  systemctl disable s5m-server || return 1
  rm -f -- "$binary" "$unit" || return 1
  systemctl daemon-reload || return 1
  return 0
}
