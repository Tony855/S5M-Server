#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
PORT="${1:-}"; ENV_FILE="${2:-/etc/s5m-server/config.env}"
[[ "$PORT" =~ ^[0-9]{1,5}$ ]] && (( 10#$PORT >= 1 && 10#$PORT <= 65535 )) || { echo "invalid backend port" >&2; exit 2; }
[[ -f "$ENV_FILE" && ! -L "$ENV_FILE" ]] || { echo "unsafe config file" >&2; exit 1; }
# Import only the explicitly supported, non-secret TLS settings; never source config.env.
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
save_setting() {
 python3 - "$ENV_FILE" "$1" "$2" <<'PY'
import os,sys,tempfile
path,key,value=sys.argv[1:]
if any(c in value for c in "\r\n"): raise SystemExit("invalid setting")
with open(path,encoding="utf-8") as f: lines=f.readlines()
prefix=key+"="; out=[]; found=False
for line in lines:
 if line.lstrip().startswith(prefix):
  if not found: out.append(prefix+value+"\n"); found=True
 else: out.append(line)
if not found: out.append(prefix+value+"\n")
fd,tmp=tempfile.mkstemp(prefix=".config.env.",dir=os.path.dirname(path))
try:
 os.fchmod(fd,0o600)
 with os.fdopen(fd,"w",encoding="utf-8") as f: f.writelines(out); f.flush(); os.fsync(f.fileno())
 os.replace(tmp,path); os.chmod(path,0o600)
finally:
 if os.path.exists(tmp): os.unlink(tmp)
PY
}
DOMAIN="${S5M_SERVER_DOMAIN:-}"
if [[ -z "$DOMAIN" && -t 0 ]]; then read -r -p "主控域名（留空跳过 HTTPS）: " DOMAIN; fi
if [[ -z "$DOMAIN" ]]; then echo "[S5M-Server][TLS] skipped."; exit 0; fi
DOMAIN="${DOMAIN,,}"
[[ "$DOMAIN" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$ ]] || { echo "invalid domain" >&2; exit 1; }
MODE="${S5M_SERVER_TLS_MODE:-}"
if [[ -z "$MODE" && -t 0 ]]; then
 read -r -p "证书方式 [1=Let's Encrypt, 2=已有证书, 3=跳过，默认1]: " choice
 case "${choice:-1}" in 1) MODE=letsencrypt ;; 2) MODE=custom ;; *) exit 0 ;; esac
fi
[[ "$MODE" == letsencrypt || "$MODE" == custom ]] || { echo "set S5M_SERVER_TLS_MODE=letsencrypt|custom in config.env" >&2; exit 1; }
EMAIL="${S5M_SERVER_CERT_EMAIL:-}"; CERT="${S5M_SERVER_CERT_FILE:-}"; KEY="${S5M_SERVER_KEY_FILE:-}"
if [[ "$MODE" == letsencrypt ]]; then
 if [[ -z "$EMAIL" && -t 0 ]]; then read -r -p "证书通知邮箱: " EMAIL; fi
 [[ "$EMAIL" =~ ^[^[:space:]@]+@[^[:space:]@]+\.[^[:space:]@]+$ ]] || { echo "valid certificate email required" >&2; exit 1; }
else
 if [[ -z "$CERT" && -t 0 ]]; then read -r -p "证书链路径: " CERT; fi
 if [[ -z "$KEY" && -t 0 ]]; then read -r -p "私钥路径: " KEY; fi
 [[ "$CERT" =~ ^\/[A-Za-z0-9._/-]+$ ]] || { echo "certificate path must be absolute and contain no special characters" >&2; exit 1; }
 [[ "$KEY" =~ ^\/[A-Za-z0-9._/-]+$ ]] || { echo "private-key path must be absolute and contain no special characters" >&2; exit 1; }
 # Certbot and common certificate stores expose symlinked live paths.
 CERT="$(realpath -e -- "$CERT")" || { echo "certificate path does not resolve" >&2; exit 1; }
 KEY="$(realpath -e -- "$KEY")" || { echo "private-key path does not resolve" >&2; exit 1; }
 [[ -f "$CERT" && -r "$CERT" ]] || { echo "invalid certificate file" >&2; exit 1; }
 [[ -f "$KEY" && -r "$KEY" ]] || { echo "invalid private key file" >&2; exit 1; }
 openssl x509 -in "$CERT" -noout -checkhost "$DOMAIN" >/dev/null
 openssl x509 -in "$CERT" -noout -checkend 0 >/dev/null
 openssl pkey -in "$KEY" -noout >/dev/null
 cert_pub="$(openssl x509 -in "$CERT" -pubkey -noout | openssl pkey -pubin -outform DER 2>/dev/null | sha256sum | cut -d' ' -f1)"
 key_pub="$(openssl pkey -in "$KEY" -pubout -outform DER 2>/dev/null | sha256sum | cut -d' ' -f1)"
 [[ -n "$cert_pub" && "$cert_pub" == "$key_pub" ]] || { echo "certificate and private key do not match" >&2; exit 1; }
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

# Older releases used sites-available/s5m-server (without .conf) and did not
# write the managed marker. Adopt only the exact, enabled legacy layout after
# validating its domain, ACME webroot, Let's Encrypt paths, and loopback proxy.
if [[ ! -e "$CONF" && ! -L "$CONF" && -f "$LEGACY_CONF" && ! -L "$LEGACY_CONF" \
      && -L "$LEGACY_ENABLED" && "$(readlink "$LEGACY_ENABLED")" == "$LEGACY_CONF" ]]; then
 legacy_names="$(grep -Ec '^[[:space:]]*server_name[[:space:]]+' "$LEGACY_CONF" || true)"
 legacy_domain_names="$(grep -Ec "^[[:space:]]*server_name[[:space:]]+$DOMAIN;[[:space:]]*$" "$LEGACY_CONF" || true)"
 legacy_proxy_count="$(grep -Ec '^[[:space:]]*proxy_pass[[:space:]]+http://127\\.0\\.0\\.1:[0-9]{1,5};[[:space:]]*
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
if [[ -f "$CONF" ]]; then managed_count="$(grep -Ec "^[[:space:]]*server_name[[:space:]]+$DOMAIN[[:space:]]*;" "$CONF" || true)"; fi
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
 local tmp; tmp="$(mktemp /etc/nginx/sites-available/.s5m-server.XXXXXX)"
 cat >"$tmp"; chown root:root "$tmp"; chmod 0644 "$tmp"; mv -f "$tmp" "$CONF"
}
if [[ "$MODE" == letsencrypt ]]; then
 write_config <<EOF
# S5M-SERVER-MANAGED-VHOST
server {
 listen 80;
 listen [::]:80;
 server_name $DOMAIN;
 location ^~ /.well-known/acme-challenge/ { root $WEBROOT; }
 location / { return 404; }
}
EOF
 ln -sfn "$CONF" "$ENABLED"
 if ! nginx -t || ! systemctl reload nginx; then restore_config; echo "temporary ACME vhost failed" >&2; exit 1; fi
 if ! certbot certonly --webroot -w "$WEBROOT" -d "$DOMAIN" --email "$EMAIL" --agree-tos --non-interactive --keep-until-expiring; then
  restore_config; echo "certificate issuance failed; prior Nginx config restored" >&2; exit 1
 fi
 CERT="/etc/letsencrypt/live/$DOMAIN/fullchain.pem"; KEY="/etc/letsencrypt/live/$DOMAIN/privkey.pem"
fi
write_config <<EOF
# S5M-SERVER-MANAGED-VHOST
server {
 listen 80;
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
 install -d -o root -g root -m 0755 /etc/letsencrypt/renewal-hooks/deploy
 printf '#!/usr/bin/env sh\nset -eu\nnginx -t\nsystemctl reload nginx\n' > /etc/letsencrypt/renewal-hooks/deploy/50-s5m-server-nginx-reload
 chmod 0755 /etc/letsencrypt/renewal-hooks/deploy/50-s5m-server-nginx-reload
 systemctl enable --now certbot.timer >/dev/null 2>&1 || echo "warning: certbot.timer unavailable" >&2
fi
save_setting S5M_SERVER_DOMAIN "$DOMAIN"
save_setting S5M_SERVER_TLS_MODE "$MODE"
[[ "$MODE" != letsencrypt ]] || save_setting S5M_SERVER_CERT_EMAIL "$EMAIL"
if [[ "$MODE" == custom ]]; then save_setting S5M_SERVER_CERT_FILE "$CERT"; save_setting S5M_SERVER_KEY_FILE "$KEY"; fi
echo "[S5M-Server][TLS] HTTPS enabled: https://$DOMAIN/ -> 127.0.0.1:$PORT"
 "$LEGACY_CONF" || true)"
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
if [[ -e "$CONF" ]] && ! grep -Fq '# S5M-SERVER-MANAGED-VHOST' "$CONF"; then
 echo "refusing to overwrite an unmanaged Nginx config" >&2; exit 1
fi
if [[ -e "$CONF" ]] && ! grep -Eq "server_name[[:space:]]+$DOMAIN([[:space:];]|$)" "$CONF"; then
 echo "managed Nginx vhost belongs to another domain; refusing to overwrite" >&2; exit 1
fi
AVAILABLE="$(nginx -T 2>&1)"
domain_count="$(awk -v d="$DOMAIN" '/^[[:space:]]*server_name[[:space:]]/ { line=$0; sub(/;.*/, "", line); n=split(line, a, /[[:space:]]+/); for (i=2; i<=n; i++) if (a[i] == d) count++ } END { print count+0 }' <<<"$AVAILABLE")"
managed_count=0
if [[ -f "$CONF" ]]; then managed_count="$(grep -Ec "^[[:space:]]*server_name[[:space:]]+$DOMAIN[[:space:]]*;" "$CONF" || true)"; fi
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
 local tmp; tmp="$(mktemp /etc/nginx/sites-available/.s5m-server.XXXXXX)"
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
 if ! certbot certonly --webroot -w "$WEBROOT" -d "$DOMAIN" --email "$EMAIL" --agree-tos --non-interactive --keep-until-expiring; then
  restore_config; echo "certificate issuance failed; prior Nginx config restored" >&2; exit 1
 fi
 CERT="/etc/letsencrypt/live/$DOMAIN/fullchain.pem"; KEY="/etc/letsencrypt/live/$DOMAIN/privkey.pem"
fi
write_config <<EOF
# S5M-SERVER-MANAGED-VHOST
server {
 listen 80;
 server_name $DOMAIN;
 location ^~ /.well-known/acme-challenge/ { root $WEBROOT; }
 location / { return 301 https://\$host\$request_uri; }
}
server {
 listen 443 ssl;
 server_name $DOMAIN;
 ssl_certificate $CERT;
 ssl_certificate_key $KEY;
 ssl_protocols TLSv1.2 TLSv1.3;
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
 install -d -o root -g root -m 0755 /etc/letsencrypt/renewal-hooks/deploy
 printf '#!/usr/bin/env sh\nset -eu\nnginx -t\nsystemctl reload nginx\n' > /etc/letsencrypt/renewal-hooks/deploy/50-s5m-server-nginx-reload
 chmod 0755 /etc/letsencrypt/renewal-hooks/deploy/50-s5m-server-nginx-reload
 systemctl enable --now certbot.timer >/dev/null 2>&1 || echo "warning: certbot.timer unavailable" >&2
fi
save_setting S5M_SERVER_DOMAIN "$DOMAIN"
save_setting S5M_SERVER_TLS_MODE "$MODE"
[[ "$MODE" != letsencrypt ]] || save_setting S5M_SERVER_CERT_EMAIL "$EMAIL"
if [[ "$MODE" == custom ]]; then save_setting S5M_SERVER_CERT_FILE "$CERT"; save_setting S5M_SERVER_KEY_FILE "$KEY"; fi
echo "[S5M-Server][TLS] HTTPS enabled: https://$DOMAIN/ -> 127.0.0.1:$PORT"
