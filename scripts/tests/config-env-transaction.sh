#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
# shellcheck source=../lib/config-env-transaction.sh
source "$ROOT/scripts/lib/config-env-transaction.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
config_dir="$tmp/etc"
mkdir -m 0750 "$config_dir"
config="$config_dir/config.env"
printf 'original=keep\nsecret=do-not-change\n' >"$config"
chmod 0640 "$config"
before="$(sha256sum "$config" | cut -d' ' -f1)"
mode_before="$(stat -c '%a' "$config")"

s5m_config_transaction_begin "$config" "$config_dir"
printf 'mutated=yes\n' >"$config"
s5m_config_transaction_finish 1
[[ "$(sha256sum "$config" | cut -d' ' -f1)" == "$before" ]]
[[ "$(stat -c '%a' "$config")" == "$mode_before" ]]

# An early installer failure (before the full installer trap exists) must restore config.env.
early_before="$(sha256sum "$config" | cut -d' ' -f1)"
if (
  source "$ROOT/scripts/lib/config-env-transaction.sh"
  s5m_config_transaction_begin "$config" "$config_dir"
  trap 's5m_config_transaction_finish "$?"' EXIT
  printf 'early-partial=yes\n' >"$config"
  exit 17
); then
  echo "early-failure simulation unexpectedly succeeded" >&2
  exit 1
else
  early_status=$?
  [[ "$early_status" == 17 ]]
fi
[[ "$(sha256sum "$config" | cut -d' ' -f1)" == "$early_before" ]]

# A committed transaction keeps the new content on successful completion.
s5m_config_transaction_begin "$config" "$config_dir"
printf 'committed=yes\n' >"$config"
s5m_config_transaction_commit
s5m_config_transaction_finish 0
grep -Fxq 'committed=yes' "$config"

# A failed first-time install must not leave a partially generated config.
new_config="$config_dir/new.env"
s5m_config_transaction_begin "$new_config" "$config_dir"
printf 'partial=1\n' >"$new_config"
s5m_config_transaction_finish 1
[[ ! -e "$new_config" ]]

# The transaction helper intentionally leaves its advisory lock inode in place.
# Remove it only after all prior transactions have finished so the symlink and
# FIFO cases can install their own hostile lock-path fixtures.
rm -f -- "$config_dir/.config.env.lock"

# A symlinked lock path must be rejected without changing its target.
printf 'external-sensitive-content\n' >"$tmp/external-target"
chmod 0640 "$tmp/external-target"
external_before="$(sha256sum "$tmp/external-target" | cut -d' ' -f1)"
external_mode="$(stat -c '%a' "$tmp/external-target")"
ln -s "$tmp/external-target" "$config_dir/.config.env.lock"
if s5m_config_transaction_begin "$config" "$config_dir" >/dev/null 2>&1; then
  echo "configuration transaction accepted a symlinked lock" >&2
  exit 1
fi
[[ "$(sha256sum "$tmp/external-target" | cut -d' ' -f1)" == "$external_before" ]]
[[ "$(stat -c '%a' "$tmp/external-target")" == "$external_mode" ]]
rm "$config_dir/.config.env.lock"

# Special files are also rejected before opening the lock.
mkfifo "$config_dir/.config.env.lock"
if s5m_config_transaction_begin "$config" "$config_dir" >/dev/null 2>&1; then
  echo "configuration transaction accepted a FIFO lock" >&2
  exit 1
fi
rm "$config_dir/.config.env.lock"

# A failed atomic restore must retain the original snapshot for manual recovery.
failure_config="$config_dir/rollback-failure.env"
printf 'rollback-original=preserve\n' >"$failure_config"
chmod 0600 "$failure_config"
(
  source "$ROOT/scripts/lib/config-env-transaction.sh"
  s5m_config_transaction_begin "$failure_config" "$config_dir"
  retained_backup="$S5M_CONFIG_TXN_BACKUP"
  printf 'rollback-mutated=yes\n' >"$failure_config"
  mv() {
    local destination="${!#}"
    if [[ "$destination" == "$failure_config" ]]; then
      return 1
    fi
    command mv "$@"
  }
  if s5m_config_transaction_finish 1; then
    echo "transaction reported success despite injected restore failure" >&2
    exit 1
  fi
  [[ -f "$retained_backup" ]] || { echo "rollback snapshot was deleted after restore failure" >&2; exit 1; }
  grep -Fxq 'rollback-original=preserve' "$retained_backup"
  grep -Fxq 'rollback-mutated=yes' "$failure_config"
)

# Concurrent installers must fail closed while the first transaction holds the lock.
s5m_config_transaction_begin "$config" "$config_dir"
if (
  source "$ROOT/scripts/lib/config-env-transaction.sh"
  s5m_config_transaction_begin "$config" "$config_dir"
) >/dev/null 2>&1; then
  echo "concurrent config transaction unexpectedly acquired lock" >&2
  exit 1
fi
s5m_config_transaction_finish 0
echo "Installer config transaction tests passed."
