#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
source "$ROOT/scripts/lib/native-platform.sh"

for pair in "debian 13" "ubuntu 22.04" "ubuntu 24.04" "ubuntu 26.04"; do
  read -r id version <<<"$pair"
  s5m_native_os_supported "$id" "$version"
done
for pair in "debian 12" "ubuntu 20.04" "ubuntu 21.10" "ubuntu 27.04" "linux 26.04"; do
  read -r id version <<<"$pair"
  if s5m_native_os_supported "$id" "$version"; then
    echo "Unexpectedly accepted unsupported platform: $pair" >&2
    exit 1
  fi
done
grep -Fq 'postgresql-common' "$ROOT/scripts/lib/native-platform.sh"
grep -Fq 'apt.postgresql.org.sh' "$ROOT/scripts/lib/native-platform.sh"
grep -Fq '"$setup" -y' "$ROOT/scripts/lib/native-platform.sh"
grep -Fq 'S5M_POSTGRES_VERSION:-18' "$ROOT/scripts/lib/native-platform.sh"
grep -Fq 'apt-cache policy postgresql-${postgres_version}' "$ROOT/scripts/lib/native-platform.sh"
grep -Fq 'S5M_POSTGRES_VERSION:-18' "$ROOT/scripts/install-server-native.sh"
grep -Fq 'postgresql-${POSTGRES_VERSION}' "$ROOT/scripts/install-server-native.sh"
grep -Fq 'postgresql-client-${POSTGRES_VERSION}' "$ROOT/scripts/install-server-native.sh"
grep -Fq 'apt.postgresql.org' "$ROOT/scripts/lib/native-platform.sh"
grep -Fq 'apt-get install -y ca-certificates curl gnupg' "$ROOT/scripts/install-server-native.sh"
echo "Native Debian/Ubuntu platform support matrix passed."
