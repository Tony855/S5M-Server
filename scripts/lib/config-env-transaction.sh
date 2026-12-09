#!/usr/bin/env bash
# Shared transaction guard for installer-owned config.env mutations.
# Source this file; call begin before changing config.env, then rollback on
# failure or commit only after the installer reaches its durable commit point.

s5m_config_transaction_begin() {
  local config_file="$1"
  local lock_dir="$2"
  local lock_file
  local lock_fd_path
  local lock_fd_type

  [[ -n "$config_file" && -n "$lock_dir" ]] || return 2
  [[ ! -L "$lock_dir" && -d "$lock_dir" ]] || {
    echo "configuration transaction directory is unsafe" >&2
    return 1
  }
  [[ ! -L "$config_file" ]] || {
    echo "configuration transaction refuses a symlink" >&2
    return 1
  }
  if [[ -e "$config_file" && ! -f "$config_file" ]]; then
    echo "configuration transaction requires a regular file" >&2
    return 1
  fi

  S5M_CONFIG_TXN_FILE="$config_file"
  S5M_CONFIG_TXN_BACKUP=""
  S5M_CONFIG_TXN_EXISTED=0
  S5M_CONFIG_TXN_COMMITTED=0
  S5M_CONFIG_TXN_LOCK_FD=""

  # Never follow a pre-existing symlink or special file for the advisory lock.
  # Verify the opened descriptor as well, closing the check/open race. The lock
  # file is only flocked (never chmodded or written), so a replaced pathname
  # cannot redirect an installer mutation to the referenced target.
  lock_file="$lock_dir/.config.env.lock"
  [[ ! -L "$lock_file" ]] || {
    echo "configuration transaction lock refuses a symlink" >&2
    return 1
  }
  if [[ -e "$lock_file" && ! -f "$lock_file" ]]; then
    echo "configuration transaction lock must be a regular file" >&2
    return 1
  fi
  umask 077
  exec {S5M_CONFIG_TXN_LOCK_FD}>>"$lock_file" || return 1
  lock_fd_path="/proc/$BASHPID/fd/$S5M_CONFIG_TXN_LOCK_FD"
  # stat reports "regular empty file" for an empty lock file; accept only
  # regular-file variants and reject directories, FIFOs, sockets and devices.
  lock_fd_type="$(stat -Lc '%F' "$lock_fd_path" 2>/dev/null)" || lock_fd_type=""
  if [[ -L "$lock_file" || "$lock_fd_type" != regular* ]]; then
    eval "exec ${S5M_CONFIG_TXN_LOCK_FD}>&-"
    S5M_CONFIG_TXN_LOCK_FD=""
    echo "configuration transaction lock changed or is not a regular file" >&2
    return 1
  fi
  if ! flock -n "$S5M_CONFIG_TXN_LOCK_FD"; then
    eval "exec ${S5M_CONFIG_TXN_LOCK_FD}>&-"
    S5M_CONFIG_TXN_LOCK_FD=""
    echo "another S5M-Server installer is already modifying config.env" >&2
    return 1
  fi

  if [[ -e "$config_file" ]]; then
    S5M_CONFIG_TXN_BACKUP="$(mktemp "$lock_dir/.config.env.transaction.XXXXXX")" || return 1
    if ! cp -a -- "$config_file" "$S5M_CONFIG_TXN_BACKUP"; then
      rm -f -- "$S5M_CONFIG_TXN_BACKUP"
      S5M_CONFIG_TXN_BACKUP=""
      return 1
    fi
    S5M_CONFIG_TXN_EXISTED=1
  fi
}

s5m_config_transaction_rollback() {
  local staged
  if (( S5M_CONFIG_TXN_COMMITTED )); then
    return 0
  fi
  if (( S5M_CONFIG_TXN_EXISTED )); then
    staged="$(mktemp "$(dirname -- "$S5M_CONFIG_TXN_FILE")/.config.env.restore.XXXXXX")" || return 1
    if ! cp -p -- "$S5M_CONFIG_TXN_BACKUP" "$staged"; then
      rm -f -- "$staged"
      return 1
    fi
    if ! mv -f -- "$staged" "$S5M_CONFIG_TXN_FILE"; then
      rm -f -- "$staged"
      return 1
    fi
  else
    rm -f -- "$S5M_CONFIG_TXN_FILE" || return 1
  fi
  return 0
}

s5m_config_transaction_commit() {
  S5M_CONFIG_TXN_COMMITTED=1
}

s5m_config_transaction_finish() {
  local status="${1:-0}"
  if (( status != 0 && ! S5M_CONFIG_TXN_COMMITTED )); then
    s5m_config_transaction_rollback || {
      echo "WARNING: config.env rollback failed; backup retained at ${S5M_CONFIG_TXN_BACKUP:-unavailable}" >&2
      return 1
    }
  fi
  if [[ -n "${S5M_CONFIG_TXN_BACKUP:-}" ]]; then
    rm -f -- "$S5M_CONFIG_TXN_BACKUP"
  fi
  if [[ -n "${S5M_CONFIG_TXN_LOCK_FD:-}" ]]; then
    eval "exec ${S5M_CONFIG_TXN_LOCK_FD}>&-"
  fi
  return 0
}
