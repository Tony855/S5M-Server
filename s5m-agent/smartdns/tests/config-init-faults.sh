#!/bin/sh
set -eu

SCRIPT="${1:-s5m-agent/smartdns/cont-init.d/20-smartdns-config}"
SCRIPT="$(cd "$(dirname "$SCRIPT")" && pwd)/$(basename "$SCRIPT")"
ROOT="$(mktemp -d)"
trap 'rm -rf "$ROOT"' EXIT
BIN="$ROOT/bin"
mkdir -p "$BIN"

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "PASS: $*"; }
run_init() {
  SMARTDNS_CONFIG_PATH="$ROOT/data/smartdns.conf" \
  SMARTDNS_DEFAULT_CONFIG="$ROOT/default/smartdns.conf" \
  PATH="$BIN:$PATH" sh "$SCRIPT"
}
reset_case() {
  rm -rf "$ROOT/data" "$ROOT/default" "$BIN"
  mkdir -p "$ROOT/data" "$ROOT/default" "$BIN"
  printf 'server 1.1.1.1\n' > "$ROOT/default/smartdns.conf"
  chmod 0644 "$ROOT/default/smartdns.conf"
}

reset_case
rm "$ROOT/default/smartdns.conf"
if run_init >/dev/null 2>&1; then fail "missing default config must fail"; fi
[ ! -e "$ROOT/data/smartdns.conf" ] || fail "missing default created destination"
pass "missing default config fails closed"

reset_case
: > "$ROOT/default/smartdns.conf"
if run_init >/dev/null 2>&1; then fail "empty default config must fail"; fi
[ ! -e "$ROOT/data/smartdns.conf" ] || fail "empty default created destination"
pass "empty default config fails closed"

reset_case
printf 'do-not-touch\n' > "$ROOT/data/target.conf"
ln -s "$ROOT/data/target.conf" "$ROOT/data/smartdns.conf"
if run_init >/dev/null 2>&1; then fail "symlink config path must fail"; fi
[ -L "$ROOT/data/smartdns.conf" ] || fail "symlink config path was replaced"
[ "$(cat "$ROOT/data/target.conf")" = "do-not-touch" ] || fail "symlink target was modified"
pass "symlink config path is rejected without touching its target"

reset_case
rm -rf "$ROOT/data/smartdns.conf"
mkdir "$ROOT/data/smartdns.conf"
if run_init >/dev/null 2>&1; then fail "directory config path must fail"; fi
[ -d "$ROOT/data/smartdns.conf" ] || fail "directory config path was replaced"
pass "non-regular config path is rejected"
reset_case
cat > "$BIN/cp" <<'WRAPPER'
#!/bin/sh
[ "${FAIL_CP:-0}" = 1 ] && exit 73
exec /bin/cp "$@"
WRAPPER
chmod +x "$BIN/cp"
if FAIL_CP=1 run_init >/dev/null 2>&1; then fail "copy failure must fail"; fi
[ ! -e "$ROOT/data/smartdns.conf" ] || fail "copy failure left destination"
[ -z "$(find "$ROOT/data" -maxdepth 1 -name "smartdns.conf.tmp.*" -print -quit)" ] || fail "copy failure left temp file"
pass "copy failure cleans staging file and fails"

reset_case
cat > "$BIN/mv" <<'WRAPPER'
#!/bin/sh
[ "${FAIL_MV:-0}" = 1 ] && exit 74
exec /bin/mv "$@"
WRAPPER
chmod +x "$BIN/mv"
: > "$ROOT/data/smartdns.conf"
if FAIL_MV=1 run_init >/dev/null 2>&1; then fail "atomic rename failure must fail"; fi
[ -f "$ROOT/data/smartdns.conf" ] || fail "rename failure removed existing destination"
[ ! -s "$ROOT/data/smartdns.conf" ] || fail "rename failure replaced destination"
[ -z "$(find "$ROOT/data" -maxdepth 1 -name "smartdns.conf.tmp.*" -print -quit)" ] || fail "rename failure left temp file"
pass "atomic rename failure leaves original destination untouched"

reset_case
run_init || fail "initialization should succeed"
cmp -s "$ROOT/default/smartdns.conf" "$ROOT/data/smartdns.conf" || fail "default content mismatch"
[ "$(stat -c %a "$ROOT/data/smartdns.conf")" = 600 ] || fail "new config mode is not 0600"
[ -z "$(find "$ROOT/data" -maxdepth 1 -name "smartdns.conf.tmp.*" -print -quit)" ] || fail "successful init left temp file"
pass "successful initialization installs complete 0600 config"

reset_case
printf 'operator-owned-config\n' > "$ROOT/data/smartdns.conf"
chmod 0644 "$ROOT/data/smartdns.conf"
run_init || fail "existing config should be retained"
[ "$(cat "$ROOT/data/smartdns.conf")" = "operator-owned-config" ] || fail "operator config overwritten"
[ "$(stat -c %a "$ROOT/data/smartdns.conf")" = 600 ] || fail "existing config mode not hardened"
pass "existing operator config is preserved and permissions hardened"

reset_case
cat > "$ROOT/data/smartdns.conf" <<'CONFIG'
server-tls 1.1.1.1:853 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com
server-tls 8.8.8.8:853 -host-name dns.google -tls-host-verify dns.google
server-tls 223.5.5.5:853 -host-name dns.alidns.com -tls-host-verify dns.alidns.com -group china-dot -exclude-default-group
server-tls 223.6.6.6:853 -host-name dns.alidns.com -tls-host-verify dns.alidns.com -group china-dot -exclude-default-group
server-tls 1.12.12.12:853 -host-name dot.pub -tls-host-verify dot.pub -group china-dot -exclude-default-group
server-tls 120.53.53.53:853 -host-name dot.pub -tls-host-verify dot.pub -group china-dot -exclude-default-group
cache-size 1234
CONFIG
run_init || fail "stock IPv4 SmartDNS profile should migrate to dual-stack"
grep -Fqx 'server-https https://dns.alidns.com/dns-query -host-ip 2400:3200::1 -host-name dns.alidns.com -tls-host-verify dns.alidns.com -group china-dot -exclude-default-group' "$ROOT/data/smartdns.conf" || fail "AliDNS IPv6 primary DoH peer was not added"
grep -Fqx 'server-https https://dns.alidns.com/dns-query -host-ip 2400:3200:baba::1 -host-name dns.alidns.com -tls-host-verify dns.alidns.com -group china-dot -exclude-default-group' "$ROOT/data/smartdns.conf" || fail "AliDNS IPv6 secondary DoH peer was not added"
grep -Fqx 'cache-size 1234' "$ROOT/data/smartdns.conf" || fail "custom cache setting was not preserved"
grep -Fqx 'server-https https://cloudflare-dns.com/dns-query -group default -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com' "$ROOT/data/smartdns.conf" || fail "Cloudflare DoH upstream was not installed"
grep -Fqx 'server-https https://dns.google/dns-query -group default -host-name dns.google -tls-host-verify dns.google' "$ROOT/data/smartdns.conf" || fail "Google DoH upstream was not installed"
if grep -Eq '^server-tls (1\.1\.1\.1|8\.8\.8\.8|\[2606:4700:4700::1111\]|\[2001:4860:4860::8888\]):853' "$ROOT/data/smartdns.conf"; then fail "overseas DoT upstream survived DoH migration"; fi
grep -Fqx 'server-https https://dns.alidns.com/dns-query -host-ip 223.5.5.5 -host-name dns.alidns.com -tls-host-verify dns.alidns.com -group china-dot -exclude-default-group' "$ROOT/data/smartdns.conf" || fail "AliDNS IPv4 DoH was not installed"
grep -Fqx 'proxy-server socks5://127.0.0.1:7890 -name mihomo-bootstrap' "$ROOT/data/smartdns.conf" || fail "Mihomo SOCKS bootstrap proxy was not installed"
grep -Fqx 'server 223.5.5.5 -group bootstrap-dns -exclude-default-group -proxy mihomo-bootstrap' "$ROOT/data/smartdns.conf" || fail "bootstrap DNS resolver was not installed"
grep -Fqx 'nameserver /cloudflare-dns.com/bootstrap-dns' "$ROOT/data/smartdns.conf" || fail "Cloudflare bootstrap mapping was not installed"
grep -Fqx 'nameserver /dns.google/bootstrap-dns' "$ROOT/data/smartdns.conf" || fail "Google bootstrap mapping was not installed"
grep -Fqx 'server-https https://doh.pub/dns-query -host-ip 1.12.12.12 -host-name doh.pub -tls-host-verify doh.pub -group china-dot -exclude-default-group' "$ROOT/data/smartdns.conf" || fail "DNSPod IPv4 DoH was not installed"
if grep -Eq '^server-tls .* -group china-dot([[:space:]]|$)' "$ROOT/data/smartdns.conf"; then fail "domestic DoT upstream survived DoH migration"; fi
[ "$(stat -c %a "$ROOT/data/smartdns.conf")" = 600 ] || fail "migrated config mode is not 0600"
pass "stock IPv4 SmartDNS profile migrates atomically to domestic dual-stack DoH plus overseas DoH and preserves custom settings"

reset_case
cat > "$ROOT/data/smartdns.conf" <<'CONFIG'
server-tls 1.1.1.1:853 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com
server-tls [2606:4700:4700::1111]:853 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com
server-tls [2606:4700:4700::1111]:853 -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com
server-tls 8.8.8.8:853 -host-name dns.google -tls-host-verify dns.google
server-tls [2001:4860:4860::8888]:853 -host-name dns.google -tls-host-verify dns.google
server-tls [2001:4860:4860::8888]:853 -host-name dns.google -tls-host-verify dns.google
server-tls 223.5.5.5:853 -host-name dns.alidns.com -tls-host-verify dns.alidns.com -group china-dot -exclude-default-group
server-tls 223.6.6.6:853 -host-name dns.alidns.com -tls-host-verify dns.alidns.com -group china-dot -exclude-default-group
server-tls [2400:3200::1]:853 -host-name dns.alidns.com -tls-host-verify dns.alidns.com -group china-dot -exclude-default-group
server-tls [2400:3200:baba::1]:853 -host-name dns.alidns.com -tls-host-verify dns.alidns.com -group china-dot -exclude-default-group
server-tls 1.12.12.12:853 -host-name dot.pub -tls-host-verify dot.pub -group china-dot -exclude-default-group
server-tls 120.53.53.53:853 -host-name dot.pub -tls-host-verify dot.pub -group china-dot -exclude-default-group
cache-size 2345
CONFIG
run_init || fail "existing duplicate overseas DoT profile should migrate"
[ "$(grep -Fc 'server-https https://cloudflare-dns.com/dns-query -group default -host-name cloudflare-dns.com -tls-host-verify cloudflare-dns.com' "$ROOT/data/smartdns.conf")" = 1 ] || fail "Cloudflare DoH migration was not deduplicated"
[ "$(grep -Fc 'server-https https://dns.google/dns-query -group default -host-name dns.google -tls-host-verify dns.google' "$ROOT/data/smartdns.conf")" = 1 ] || fail "Google DoH migration was not deduplicated"
grep -Fqx 'proxy-server socks5://127.0.0.1:7890 -name mihomo-bootstrap' "$ROOT/data/smartdns.conf" || fail "Mihomo SOCKS bootstrap proxy was not installed"
grep -Fqx 'server 223.5.5.5 -group bootstrap-dns -exclude-default-group -proxy mihomo-bootstrap' "$ROOT/data/smartdns.conf" || fail "bootstrap DNS resolver was not installed"
grep -Fqx 'nameserver /cloudflare-dns.com/bootstrap-dns' "$ROOT/data/smartdns.conf" || fail "Cloudflare bootstrap mapping was not installed"
grep -Fqx 'nameserver /dns.google/bootstrap-dns' "$ROOT/data/smartdns.conf" || fail "Google bootstrap mapping was not installed"
if grep -Eq '^server-https https://(1[.]1[.]1[.]1|8[.]8[.]8[.]8)/dns-query' "$ROOT/data/smartdns.conf"; then fail "literal-IP overseas DoH endpoints survived migration"; fi
if grep -Eq '^server-tls (1\\.1\\.1\\.1|8\\.8\\.8\\.8|\\[2606:4700:4700::1111\\]|\\[2001:4860:4860::8888\\]):853' "$ROOT/data/smartdns.conf"; then fail "duplicate overseas DoT entries survived migration"; fi
grep -Fqx 'server-https https://dns.alidns.com/dns-query -host-ip 2400:3200::1 -host-name dns.alidns.com -tls-host-verify dns.alidns.com -group china-dot -exclude-default-group' "$ROOT/data/smartdns.conf" || fail "domestic AliDNS IPv6 DoH upstream was not migrated"
grep -Fqx 'cache-size 2345' "$ROOT/data/smartdns.conf" || fail "operator cache setting was not preserved"
pass "duplicate overseas DoT entries migrate once to DoH while domestic DoH and operator settings remain intact"


reset_case
cat > "$BIN/cp" <<'WRAPPER'
#!/bin/sh
[ "${FAIL_CP:-0}" = 1 ] && exit 73
exec /bin/cp "$@"
WRAPPER
chmod +x "$BIN/cp"
if FAIL_CP=1 run_init >/dev/null 2>&1; then fail "injected failure unexpectedly succeeded"; fi
run_init || fail "initializer did not recover after transient failure"
[ "$(stat -c %a "$ROOT/data/smartdns.conf")" = 600 ] || fail "recovered config mode incorrect"
pass "retry after transient initialization failure recovers cleanly"

echo "All SmartDNS config initialization fault-injection tests passed."
