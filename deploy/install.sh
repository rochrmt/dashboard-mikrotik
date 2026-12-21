#!/usr/bin/env bash
set -euo pipefail

APP_ROOT=/opt/dashboard-mikrotik
REPO_URL=https://github.com/rochrmt/dashboard-mikrotik.git
BRANCH=main
CONFIG_DIR=/etc/dashboard-mikrotik
DATA_DIR=/var/lib/dashboard-mikrotik
BOOTSTRAP_FILE=/root/mikrotik-admin/secrets/dashboard-admin-bootstrap.env
ZABBIX_SECRET_FILE=/root/mikrotik-admin/secrets/zabbix-admin.env
CA_SOURCE=/root/mikrotik-admin/ca/mikrotik-central-ca.crt

if [ "${EUID}" -ne 0 ]; then
  echo "Ce script doit être exécuté en root." >&2
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y git curl nginx nodejs npm openssh-client python3 python3-pip python3-venv openssl

if ! id -u dashboard >/dev/null 2>&1; then
  useradd --system --home-dir "$DATA_DIR" --shell /usr/sbin/nologin dashboard
fi

install -d -m 0750 -o root -g dashboard "$CONFIG_DIR"
install -d -m 0750 -o dashboard -g dashboard "$DATA_DIR" "$DATA_DIR/router-backups"
install -d -m 0700 -o root -g root /root/mikrotik-admin/secrets

if [ ! -d "$APP_ROOT/.git" ]; then
  rm -rf "$APP_ROOT"
  git clone --branch "$BRANCH" "$REPO_URL" "$APP_ROOT"
else
  git -C "$APP_ROOT" fetch origin "$BRANCH"
  git -C "$APP_ROOT" checkout "$BRANCH"
  git -C "$APP_ROOT" pull --ff-only origin "$BRANCH"
fi

node_major="$(node -p 'Number(process.versions.node.split(".")[0])' 2>/dev/null || echo 0)"
if [ "$node_major" -lt 18 ]; then
  echo "Node.js 18 ou plus est requis pour compiler le frontend." >&2
  exit 1
fi

python3 -m venv "$APP_ROOT/backend/.venv"
"$APP_ROOT/backend/.venv/bin/pip" install --disable-pip-version-check -r "$APP_ROOT/backend/requirements.txt"

cd "$APP_ROOT/frontend"
npm ci --legacy-peer-deps
npm run build

rm -rf "$APP_ROOT/backend/static"
mkdir -p "$APP_ROOT/backend/static"
cp -a "$APP_ROOT/frontend/dist/." "$APP_ROOT/backend/static/"
rm -rf "$APP_ROOT/frontend/node_modules"

if [ -f "$CA_SOURCE" ]; then
  install -m 0644 -o root -g root "$CA_SOURCE" "$CONFIG_DIR/mikrotik-central-ca.crt"
else
  echo "CA interne introuvable: $CA_SOURCE" >&2
  exit 1
fi

if [ ! -f "$CONFIG_DIR/central-automation_ed25519" ]; then
  ssh-keygen -q -t ed25519 -N '' -C 'dashboard-central-automation' -f "$CONFIG_DIR/central-automation_ed25519"
fi
chown dashboard:dashboard "$CONFIG_DIR/central-automation_ed25519"
chmod 0600 "$CONFIG_DIR/central-automation_ed25519"
chown root:dashboard "$CONFIG_DIR/central-automation_ed25519.pub"
chmod 0644 "$CONFIG_DIR/central-automation_ed25519.pub"

ZBX_ADMIN_USER_VALUE=""
ZBX_ADMIN_PASSWORD_VALUE=""
if [ -f "$ZABBIX_SECRET_FILE" ]; then
  set -a
  # shellcheck disable=SC1090
  . <(tr -d '\r' < "$ZABBIX_SECRET_FILE")
  set +a
  ZBX_ADMIN_USER_VALUE="${ZBX_ADMIN_USER:-}"
  ZBX_ADMIN_PASSWORD_VALUE="${ZBX_ADMIN_PASSWORD:-}"
fi

if [ ! -f "$CONFIG_DIR/dashboard.env" ]; then
  dashboard_secret="$(openssl rand -hex 32)"
  backup_secret="$(openssl rand -hex 32)"
  cat > "$CONFIG_DIR/dashboard.env" <<EOF
APP_ENV=production
DATABASE_PATH=$DATA_DIR/dashboard.db
BACKUP_DIR=$DATA_DIR/router-backups
SESSION_COOKIE=mikdash_session
SESSION_TTL_MINUTES=720
COOKIE_SECURE=true
DASHBOARD_SECRET_KEY=$dashboard_secret
BACKUP_ENCRYPTION_KEY=$backup_secret

ZABBIX_API_URL=https://10.20.0.1/api_jsonrpc.php
ZABBIX_USERNAME=$ZBX_ADMIN_USER_VALUE
ZABBIX_PASSWORD=$ZBX_ADMIN_PASSWORD_VALUE
ZABBIX_API_TOKEN=
ZABBIX_CA_CERT=$CONFIG_DIR/mikrotik-central-ca.crt
ZABBIX_TIMEOUT=12
ZABBIX_CACHE_SECONDS=30

ROUTER_SSH_USERNAME=central-automation
ROUTER_SSH_PRIVATE_KEY=$CONFIG_DIR/central-automation_ed25519
ROUTER_SSH_PUBLIC_KEY=$CONFIG_DIR/central-automation_ed25519.pub
ROUTER_SSH_PORT=22
ROUTER_SSH_TIMEOUT=12
ROUTER_COMMAND_TIMEOUT=25
EOF
  chown root:dashboard "$CONFIG_DIR/dashboard.env"
  chmod 0640 "$CONFIG_DIR/dashboard.env"
fi

set -a
# shellcheck disable=SC1090
. "$CONFIG_DIR/dashboard.env"
set +a

cd "$APP_ROOT/backend"
user_count="$(runuser -u dashboard -- env \
  PYTHONPATH="$APP_ROOT/backend" \
  DATABASE_PATH="$DATABASE_PATH" \
  BACKUP_DIR="$BACKUP_DIR" \
  "$APP_ROOT/backend/.venv/bin/python" - <<'PY'
from app.db import connect, init_db
init_db()
with connect() as conn:
    print(conn.execute('SELECT COUNT(*) FROM users').fetchone()[0])
PY
)"

if [ "$user_count" = "0" ]; then
  bootstrap_password="$(openssl rand -base64 24 | tr -d '\n')"
  runuser -u dashboard -- env \
    PYTHONPATH="$APP_ROOT/backend" \
    DATABASE_PATH="$DATABASE_PATH" \
    BACKUP_DIR="$BACKUP_DIR" \
    DASHBOARD_BOOTSTRAP_PASSWORD="$bootstrap_password" \
    "$APP_ROOT/backend/.venv/bin/python" -m app.manage create-user admin Administrateur
  cat > "$BOOTSTRAP_FILE" <<EOF
DASHBOARD_ADMIN_USERNAME=admin
DASHBOARD_ADMIN_PASSWORD=$bootstrap_password
EOF
  chmod 0600 "$BOOTSTRAP_FILE"
  chown root:root "$BOOTSTRAP_FILE"
fi

chown -R dashboard:dashboard "$DATA_DIR"
chmod 0750 "$DATA_DIR" "$DATA_DIR/router-backups"
if [ -f "$DATA_DIR/dashboard.db" ]; then
  chmod 0640 "$DATA_DIR/dashboard.db"
fi

install -d -m 0750 -o root -g dashboard "$DATA_DIR/provision/results"
install -d -m 0700 -o dashboard -g dashboard "$DATA_DIR/provision/requests"
chmod 0750 "$DATA_DIR/provision"
chown root:dashboard "$DATA_DIR/provision"
chmod 0700 "$APP_ROOT/deploy/provision-worker.py"

install -m 0644 -o root -g root "$APP_ROOT/deploy/dashboard-mikrotik.service" /etc/systemd/system/dashboard-mikrotik.service
install -m 0644 -o root -g root "$APP_ROOT/deploy/dashboard-provision.service" /etc/systemd/system/dashboard-provision.service
install -m 0644 -o root -g root "$APP_ROOT/deploy/dashboard-provision.path" /etc/systemd/system/dashboard-provision.path
install -m 0644 -o root -g root "$APP_ROOT/deploy/nginx-dashboard.conf" /etc/nginx/conf.d/dashboard-mikrotik.conf

systemctl daemon-reload
systemctl enable --now dashboard-provision.path
systemctl enable dashboard-mikrotik.service
systemctl restart dashboard-mikrotik.service

nginx -t
systemctl reload nginx.service

if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'; then
  if ! ufw status 2>/dev/null | grep -qE '10\.20\.0\.1[[:space:]]+8443/tcp'; then
    ufw allow in on wg0 from 10.20.0.0/16 to 10.20.0.1 port 8443 proto tcp comment 'Dashboard MikroTik HTTPS via VPN' >/dev/null
  fi
fi

for attempt in $(seq 1 30); do
  if curl -fsS http://127.0.0.1:8787/api/health >/dev/null 2>&1; then
    break
  fi
  if [ "$attempt" = "30" ]; then
    echo "Le service ne répond pas sur 127.0.0.1:8787." >&2
    systemctl status dashboard-mikrotik.service --no-pager >&2 || true
    exit 1
  fi
  sleep 1
done

curl -fsS --cacert "$CONFIG_DIR/mikrotik-central-ca.crt" https://10.20.0.1:8443/api/health >/dev/null

printf '\nInstallation terminée.\n'
printf 'Console: https://10.20.0.1:8443\n'
if [ -f "$BOOTSTRAP_FILE" ]; then
  printf 'Identifiants initiaux protégés: %s\n' "$BOOTSTRAP_FILE"
fi
printf 'Journal service: journalctl -u dashboard-mikrotik -f\n'
