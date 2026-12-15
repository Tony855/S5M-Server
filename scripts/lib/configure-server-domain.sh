#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

ACTION="${1:-}"
case "$ACTION" in
  --prepare)
    [[ $# -eq 2 ]] || { echo "usage: $0 --prepare CONFIG_ENV" >&2; exit 2; }
    PORT=""
    ENV_FILE="$2"
    ;;
  --apply)
    [[ $# -eq 3 ]] || { echo "usage: $0 --apply PORT CONFIG_ENV" >&2; exit 2; }
    PORT="$2"
    ENV_FILE="$3"
    [[ "$PORT" =~ ^[0-9]{1,5}$ ]] && (( 10#$PORT >= 1 && 10#$PORT <= 65535 )) || { echo "invalid backend port" >&2; exit 2; }
    ;;
  *)
    echo "usage: $0 --prepare CONFIG_ENV | --apply PORT CONFIG_ENV" >&2
    exit 2
    ;;
esac
[[ -f "$ENV_FILE" && ! -L "$ENV_FILE" ]] || { echo "unsafe config file" >&2; exit 1; }

# Import only non-secret domain/TLS settings; never source config.env.
load_settings() {
  eval "$(python3 - "$ENV_FILE" <<'PY'
import shlex,sys
allowed={"S5M_SERVER_DOMAIN","S5M_SERVER_TLS_MODE","S5M_SERVER_CERT_EMAIL","S5M_SERVER_CERT_FILE","S5M_SERVER_KEY_FILE"}
values={}
for raw in open(sys.argv[1],encoding="utf-8"):
 line=raw.strip()
 if not line or line.startswith("#") or "=" not in line: continue
 k,v=line.split("=",1); k=k.strip(); v=v.strip()
 if k in allowed:
  if len(v)>=2 and v[0]==v[-1] and v[0] in "\"'": v=v[1:-1]
  values[k]=v
for k,v in values.items(): print("export "+k+"="+shlex.quote(v))
PY
)"
}
save_settings() {
  python3 - "$ENV_FILE" "$@" <<'PY'
import os
import re
import stat
import sys
import tempfile

path, *arguments = sys.argv[1:]
if len(arguments) == 0 or len(arguments) % 2:
    raise SystemExit("settings must be supplied as KEY VALUE pairs")
updates = {}
for key, value in zip(arguments[0::2], arguments[1::2]):
    if not re.fullmatch(r"[A-Z][A-Z0-9_]*", key) or any(c in value for c in "\r\n"):
        raise SystemExit("invalid setting")
    updates[key] = value

st = os.stat(path, follow_symlinks=False)
if not stat.S_ISREG(st.st_mode):
    raise SystemExit("config file must be regular")
with open(path, encoding="utf-8") as stream:
    lines = stream.readlines()

out = []
written = set()
pattern = re.compile(r"^\s*([A-Z][A-Z0-9_]*)\s*=")
for line in lines:
    match = pattern.match(line)
    key = match.group(1) if match else None
    if key not in updates:
        out.append(line if line.endswith("\n") else line + "\n")
    elif key not in written:
        out.append(key + "=" + updates[key] + "\n")
        written.add(key)
for key, value in updates.items():
    if key not in written:
        out.append(key + "=" + value + "\n")

fd, temporary = tempfile.mkstemp(prefix=".config.env.", dir=os.path.dirname(path))
try:
    if os.geteuid() == 0:
        os.fchown(fd, st.st_uid, st.st_gid)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        stream.writelines(out)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)
    directory_fd = os.open(os.path.dirname(path) or ".", os.O_RDONLY)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)
finally:
    if os.path.exists(temporary):
        os.unlink(temporary)

PY
}
save_setting() {
  save_settings "$1" "$2"
}
validate_domain() {
  DOMAIN="${DOMAIN,,}"
  [[ "$DOMAIN" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$ ]] || { echo "invalid domain" >&2; return 1; }
}
validate_custom_certificate() {
  [[ "$CERT" =~ ^\/[A-Za-z0-9._/-]+$ ]] || { echo "certificate path must be absolute and contain no special characters" >&2; return 1; }
  [[ "$KEY" =~ ^\/[A-Za-z0-9._/-]+$ ]] || { echo "private-key path must be absolute and contain no special characters" >&2; return 1; }
  CERT="$(realpath -e -- "$CERT")" || { echo "certificate path does not resolve" >&2; return 1; }
  KEY="$(realpath -e -- "$KEY")" || { echo "private-key path does not resolve" >&2; return 1; }
  [[ -f "$CERT" && -r "$CERT" ]] || { echo "invalid certificate file" >&2; return 1; }
  [[ -f "$KEY" && -r "$KEY" ]] || { echo "invalid private key file" >&2; return 1; }
  command -v openssl >/dev/null 2>&1 || { echo "openssl is required to validate custom certificates" >&2; return 1; }
  openssl x509 -in "$CERT" -noout -checkhost "$DOMAIN" >/dev/null
  openssl x509 -in "$CERT" -noout -checkend 0 >/dev/null
  openssl pkey -in "$KEY" -noout >/dev/null
  cert_pub="$(openssl x509 -in "$CERT" -pubkey -noout | openssl pkey -pubin -outform DER 2>/dev/null | sha256sum | cut -d' ' -f1)"
  key_pub="$(openssl pkey -in "$KEY" -pubout -outform DER 2>/dev/null | sha256sum | cut -d' ' -f1)"
  [[ -n "$cert_pub" && "$cert_pub" == "$key_pub" ]] || { echo "certificate and private key do not match" >&2; return 1; }
}
load_settings
DOMAIN="${S5M_SERVER_DOMAIN:-}"
MODE="${S5M_SERVER_TLS_MODE:-}"
EMAIL="${S5M_SERVER_CERT_EMAIL:-}"
CERT="${S5M_SERVER_CERT_FILE:-}"
KEY="${S5M_SERVER_KEY_FILE:-}"

if [[ "$ACTION" == --prepare ]]; then
  if [[ -z "$DOMAIN" && -t 0 ]]; then read -r -p "主控域名（留空跳过 HTTPS）: " DOMAIN; fi
  if [[ -z "$DOMAIN" ]]; then
    save_setting S5M_SERVER_TLS_MODE disabled
    echo "[S5M-Server][TLS] HTTPS disabled by configuration; no domain supplied."
    exit 0
  fi
  validate_domain
  if [[ -z "$MODE" || "$MODE" == disabled ]]; then
    if [[ -t 0 ]]; then
      read -r -p "证书方式 [1=Let's Encrypt, 2=已有证书, 3=跳过，默认1]: " choice
      case "${choice:-1}" in
        1) MODE=letsencrypt ;;
        2) MODE=custom ;;
        3) MODE=disabled ;;
        *) echo "invalid TLS choice" >&2; exit 2 ;;
      esac
    else
      [[ "$MODE" == disabled ]] || { echo "set S5M_SERVER_TLS_MODE=letsencrypt|custom|disabled in config.env" >&2; exit 1; }
    fi
  fi
  if [[ "$MODE" == disabled ]]; then
    save_settings S5M_SERVER_DOMAIN "$DOMAIN" S5M_SERVER_TLS_MODE disabled
    echo "[S5M-Server][TLS] HTTPS disabled by configuration."
    exit 0
  fi
  [[ "$MODE" == letsencrypt || "$MODE" == custom ]] || { echo "invalid TLS mode" >&2; exit 1; }
  if [[ "$MODE" == letsencrypt ]]; then
    if [[ -z "$EMAIL" && -t 0 ]]; then read -r -p "证书通知邮箱: " EMAIL; fi
    [[ "$EMAIL" =~ ^[^[:space:]@]+@[^[:space:]@]+\.[^[:space:]@]+$ ]] || { echo "valid certificate email required" >&2; exit 1; }
    : # Persist all TLS settings together after validation.
  else
    if [[ -z "$CERT" && -t 0 ]]; then read -r -p "证书链路径: " CERT; fi
    if [[ -z "$KEY" && -t 0 ]]; then read -r -p "私钥路径: " KEY; fi
    validate_custom_certificate
    : # Persist all TLS settings together after validation.
  fi
  if [[ "$MODE" == letsencrypt ]]; then
    save_settings S5M_SERVER_DOMAIN "$DOMAIN" S5M_SERVER_TLS_MODE "$MODE" S5M_SERVER_CERT_EMAIL "$EMAIL"
  else
    save_settings S5M_SERVER_DOMAIN "$DOMAIN" S5M_SERVER_TLS_MODE "$MODE" S5M_SERVER_CERT_FILE "$CERT" S5M_SERVER_KEY_FILE "$KEY"
  fi
  echo "[S5M-Server][TLS] Configuration collected and validated; Nginx will be applied after Server health checks."
  exit 0
fi

# Apply phase is deliberately non-interactive: every choice was collected
# before package installation, database changes, and service restart.
if [[ -z "$DOMAIN" || "$MODE" == disabled ]]; then
  echo "[S5M-Server][TLS] skipped."
  exit 0
fi
validate_domain
[[ "$MODE" == letsencrypt || "$MODE" == custom ]] || { echo "TLS settings were not prepared; rerun installer interactively." >&2; exit 1; }
if [[ "$MODE" == letsencrypt ]]; then
  [[ "$EMAIL" =~ ^[^[:space:]@]+@[^[:space:]@]+\.[^[:space:]@]+$ ]] || { echo "valid certificate email required" >&2; exit 1; }
else
  validate_custom_certificate
fi
if ! command -v nginx >/dev/null 2>&1; then
 command -v apt-get >/dev/null 2>&1 || { echo "nginx is required (Debian apt-get unavailable)" >&2; exit 1; }
 apt-get update
 DEBIAN_FRONTEND=noninteractive apt-get install -y nginx
fi
if [[ "$MODE" == letsencrypt ]] && ! command -v certbot >/dev/null 2>&1; then
 apt-get update
 DEBIAN_FRONTEND=noninteractive apt-get install -y certbot
fi
NGINX_AVAILABLE_DIR="${S5M_NGINX_AVAILABLE_DIR:-/etc/nginx/sites-available}"
NGINX_ENABLED_DIR="${S5M_NGINX_ENABLED_DIR:-/etc/nginx/sites-enabled}"
WEBROOT="${S5M_SERVER_ACME_WEBROOT:-/var/www/s5m-server-acme}"
BACKUP_DIR="${S5M_SERVER_NGINX_BACKUP_DIR:-/var/backups/s5m-server/nginx}"
CONF="$NGINX_AVAILABLE_DIR/s5m-server.conf"
ENABLED="$NGINX_ENABLED_DIR/s5m-server.conf"
LEGACY_CONF="$NGINX_AVAILABLE_DIR/s5m-server"
LEGACY_ENABLED="$NGINX_ENABLED_DIR/s5m-server"
LEGACY_ADOPTED=0
install -d -o root -g root -m 0755 "$NGINX_AVAILABLE_DIR" "$NGINX_ENABLED_DIR" "$WEBROOT/.well-known/acme-challenge" "$BACKUP_DIR"
# Correct existing directory modes too: Nginx workers must traverse the public ACME webroot.
chmod 0755 "$WEBROOT" "$WEBROOT/.well-known" "$WEBROOT/.well-known/acme-challenge"
chown root:root "$WEBROOT" "$WEBROOT/.well-known" "$WEBROOT/.well-known/acme-challenge"

# Older releases used sites-available/s5m-server (without .conf) and did not
# write the managed marker. Adopt only the exact, enabled legacy layout after
# validating its domain, ACME webroot, Let's Encrypt paths, and loopback proxy.
if [[ ! -e "$CONF" && ! -L "$CONF" && -f "$LEGACY_CONF" && ! -L "$LEGACY_CONF" \
      && -L "$LEGACY_ENABLED" && "$(readlink "$LEGACY_ENABLED")" == "$LEGACY_CONF" ]]; then
 legacy_names="$(grep -Ec '^[[:space:]]*server_name[[:space:]]+' "$LEGACY_CONF" || true)"
 legacy_domain_names="$(grep -Ec "^[[:space:]]*server_name[[:space:]]+$DOMAIN;[[:space:]]*$" "$LEGACY_CONF" || true)"
 legacy_proxy_count="$(grep -Ec '^[[:space:]]*proxy_pass[[:space:]]+http://127\.0\.0\.1:[0-9]{1,5};[[:space:]]*$' "$LEGACY_CONF" || true)"
 if [[ "$legacy_names" == 2 && "$legacy_domain_names" == 2 && "$legacy_proxy_count" == 1 ]] \
    && grep -Fq "root $WEBROOT;" "$LEGACY_CONF" \
    && grep -Fq "/etc/letsencrypt/live/$DOMAIN/fullchain.pem" "$LEGACY_CONF" \
    && grep -Fq "/etc/letsencrypt/live/$DOMAIN/privkey.pem" "$LEGACY_CONF"; then
  CONF="$LEGACY_CONF"
  ENABLED="$LEGACY_ENABLED"
  LEGACY_ADOPTED=1
  echo "[S5M-Server][TLS] adopting verified legacy S5M-Server Nginx vhost."
 fi
fi
[[ ! -L "$CONF" && ( ! -e "$CONF" || -f "$CONF" ) ]] || { echo "managed Nginx config is unsafe" >&2; exit 1; }
if [[ -e "$ENABLED" || -L "$ENABLED" ]]; then
 [[ -L "$ENABLED" && "$(readlink "$ENABLED")" == "$CONF" ]] || { echo "unexpected Nginx enabled path" >&2; exit 1; }
fi
if [[ -e "$CONF" && "$LEGACY_ADOPTED" != 1 ]] && ! grep -Fq '# S5M-SERVER-MANAGED-VHOST' "$CONF"; then
 echo "refusing to overwrite an unmanaged Nginx config" >&2; exit 1
fi
if [[ -e "$CONF" && "$LEGACY_ADOPTED" != 1 ]] && ! grep -Eq "server_name[[:space:]]+$DOMAIN([[:space:];]|$)" "$CONF"; then
 echo "managed Nginx vhost belongs to another domain; refusing to overwrite" >&2; exit 1
fi
AVAILABLE="$(nginx -T 2>&1)"
domain_count="$(awk -v d="$DOMAIN" '/^[[:space:]]*server_name[[:space:]]/ { line=$0; sub(/;.*/, "", line); n=split(line, a, /[[:space:]]+/); for (i=2; i<=n; i++) if (a[i] == d) count++ } END { print count+0 }' <<<"$AVAILABLE")"
managed_count=0
if [[ -f "$CONF" ]]; then managed_count="$(grep -Ec "^[[:space:]]*server_name[[:space:]]+${DOMAIN}[[:space:]]*;" "$CONF" || true)"; fi
if (( domain_count > managed_count )); then
 echo "domain already belongs to another Nginx vhost; refusing to overwrite" >&2; exit 1
fi
BACKUP=""; OLD_LINK=""
if [[ -e "$CONF" ]]; then BACKUP="$(mktemp "$BACKUP_DIR/s5m-server.XXXXXX")"; cp -a "$CONF" "$BACKUP"; fi
if [[ -L "$ENABLED" ]]; then OLD_LINK="$(readlink "$ENABLED")"; fi
restore_config() {
 if [[ -n "$BACKUP" ]]; then cp -a "$BACKUP" "$CONF"; else rm -f "$CONF"; fi
 if [[ -n "$OLD_LINK" ]]; then ln -sfn "$OLD_LINK" "$ENABLED"; else rm -f "$ENABLED"; fi
 nginx -t && systemctl reload nginx || true
}
write_config() {
 local tmp; tmp="$(mktemp "$NGINX_AVAILABLE_DIR/.s5m-server.XXXXXX")"
 cat >"$tmp"; chown root:root "$tmp"; chmod 0644 "$tmp"; mv -f "$tmp" "$CONF"
}
if [[ "$MODE" == letsencrypt ]]; then
 write_config <<EOF
# S5M-SERVER-MANAGED-VHOST
server {
 listen 80;
 server_name $DOMAIN;
 location ^~ /.well-known/acme-challenge/ { root $WEBROOT; }
 location / { return 404; }
}
EOF
 ln -sfn "$CONF" "$ENABLED"
 if ! nginx -t || ! systemctl reload nginx; then restore_config; echo "temporary ACME vhost failed" >&2; exit 1; fi
 # Certbot inherits the restrictive script umask; challenge files must be readable by Nginx.
 if ! ( umask 022; certbot certonly --webroot -w "$WEBROOT" -d "$DOMAIN" --email "$EMAIL" --agree-tos --non-interactive --keep-until-expiring ); then
  restore_config; echo "certificate issuance failed; prior Nginx config restored" >&2; exit 1
 fi
 CERT="/etc/letsencrypt/live/$DOMAIN/fullchain.pem"; KEY="/etc/letsencrypt/live/$DOMAIN/privkey.pem"
fi
write_config <<EOF
# S5M-SERVER-MANAGED-VHOST
server {
 listen 80;
 listen [::]:80;
 server_name $DOMAIN;
 location ^~ /.well-known/acme-challenge/ { root $WEBROOT; }
 location / { return 301 https://\$host\$request_uri; }
}
server {
 listen 443 ssl;
 listen [::]:443 ssl;
 server_name $DOMAIN;
 ssl_certificate $CERT;
 ssl_certificate_key $KEY;
 ssl_protocols TLSv1.2 TLSv1.3;
 # Preserve authenticated Agent and browser event WebSocket upgrades through HTTPS.
 location ~ ^/api/v1/(agent|events)/ws$ {
  proxy_pass http://127.0.0.1:$PORT;
  proxy_http_version 1.1;
  proxy_set_header Upgrade \$http_upgrade;
  proxy_set_header Connection "upgrade";
  proxy_set_header Host \$host;
  proxy_set_header X-Real-IP \$remote_addr;
  proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
  proxy_set_header X-Forwarded-Proto https;
  proxy_read_timeout 3600s;
  proxy_buffering off;
 }
 location / {
  proxy_pass http://127.0.0.1:$PORT;
  proxy_http_version 1.1;
  proxy_set_header Host \$host;
  proxy_set_header X-Real-IP \$remote_addr;
  proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
  proxy_set_header X-Forwarded-Proto https;
  proxy_read_timeout 90s;
 }
}
EOF
ln -sfn "$CONF" "$ENABLED"
if ! nginx -t || ! systemctl reload nginx; then restore_config; echo "final Nginx config failed; prior config restored" >&2; exit 1; fi
if [[ "$MODE" == letsencrypt ]]; then
 install -d -o root -g root -m 0755 "${S5M_CERTBOT_RENEWAL_HOOK_DIR:-/etc/letsencrypt/renewal-hooks/deploy}"
 printf '#!/usr/bin/env sh\nset -eu\nnginx -t\nsystemctl reload nginx\n' > "${S5M_CERTBOT_RENEWAL_HOOK_DIR:-/etc/letsencrypt/renewal-hooks/deploy}/50-s5m-server-nginx-reload"
 chmod 0755 "${S5M_CERTBOT_RENEWAL_HOOK_DIR:-/etc/letsencrypt/renewal-hooks/deploy}/50-s5m-server-nginx-reload"
 systemctl enable --now certbot.timer >/dev/null 2>&1 || echo "warning: certbot.timer unavailable" >&2
fi
if [[ "$MODE" == letsencrypt ]]; then
  save_settings S5M_SERVER_DOMAIN "$DOMAIN" S5M_SERVER_TLS_MODE "$MODE" S5M_SERVER_CERT_EMAIL "$EMAIL"
elif [[ "$MODE" == custom ]]; then
  save_settings S5M_SERVER_DOMAIN "$DOMAIN" S5M_SERVER_TLS_MODE "$MODE" S5M_SERVER_CERT_FILE "$CERT" S5M_SERVER_KEY_FILE "$KEY"
else
  save_settings S5M_SERVER_DOMAIN "$DOMAIN" S5M_SERVER_TLS_MODE "$MODE"
fi
echo "[S5M-Server][TLS] HTTPS enabled: https://$DOMAIN/ -> 127.0.0.1:$PORT"
