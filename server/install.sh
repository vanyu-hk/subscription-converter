#!/usr/bin/env bash
# Install private universal subscription converter service on loopback only.
# Does NOT alter TLS, firewall, DNS, or existing services.
set -euo pipefail

[[ $(id -u) == 0 ]] || { echo 'Run as root on the intended VPS.' >&2; exit 1; }
[[ $# -ge 1 && $# -le 2 ]] || { echo 'Usage: bash server/install.sh https://your-own-host.example/private-subs [loopback-port]' >&2; exit 2; }

root="$(cd "$(dirname "$0")" && pwd)"
base="$1"
port="${2:-27891}"
service=vanyu-subs
app=/opt/vanyu-subs
etc=/etc/vanyu-subs
state=/var/lib/vanyu-subs
unit=/etc/systemd/system/vanyu-subs.service

python_bin="${PYTHON_BIN:-python3}"
command -v "$python_bin" >/dev/null && command -v systemctl >/dev/null && command -v useradd >/dev/null || {
  echo 'Python 3, systemd and useradd required.' >&2
  exit 1
}

"$python_bin" - "$base" "$port" <<'PY'
import sys, socket, re
from urllib.parse import urlsplit
assert sys.version_info >= (3, 8), 'Python 3.8+ required'
p = urlsplit(sys.argv[1])
n = int(sys.argv[2])
assert (
    p.scheme == 'https'
    and p.hostname
    and not p.username
    and not p.password
    and not p.query
    and not p.fragment
    and re.fullmatch(r'(?:/[A-Za-z0-9_-]+)*/?', p.path)
), 'Verified HTTPS public base required'
assert 1024 <= n <= 65535, 'Invalid loopback port'
with socket.socket() as s:
    s.bind(('127.0.0.1', n))
PY

[[ -f "$root/../dist/index.html" && -d "$root/../dist/assets" ]] || {
  echo 'Build static frontend before installation (npm ci && npm run build).' >&2
  exit 1
}

for x in "$app" "$etc" "$state" "$unit"; do
  [[ ! -e "$x" ]] || { echo "Existing path found ($x); stop and review, no overwrite." >&2; exit 1; }
done

if getent passwd "$service" >/dev/null || getent group "$service" >/dev/null; then
  echo 'Service user/group already exists; stop and review.' >&2
  exit 1
fi

available=$(awk '/^MemAvailable:/{print $2}' /proc/meminfo)
[[ "$available" =~ ^[0-9]+$ ]] && [[ "$available" -ge 98304 ]] || {
  echo 'Less than 96 MiB available; installation stopped to protect existing services.' >&2
  exit 1
}

useradd --system --user-group --home-dir "$state" --shell /sbin/nologin "$service"
install -d -m 0755 "$app" "$app/dist"
install -d -o root -g "$service" -m 0750 "$etc"
install -d -o "$service" -g "$service" -m 0700 "$state"

install -m 0644 \
  "$root/app.py" \
  "$root/converter.py" \
  "$root/fetcher.py" \
  "$root/simple_yaml.py" \
  "$app/"
cp -a "$root/../dist/." "$app/dist/"
chown -R root:root "$app"
chmod -R a-w "$app"

umask 077
"$python_bin" - "$etc/admin.token" <<'PY'
import sys, secrets, os
fd = os.open(sys.argv[1], os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
with os.fdopen(fd, 'w') as f:
    f.write(secrets.token_urlsafe(32) + '\n')
PY
chown root:"$service" "$etc/admin.token"
chmod 0640 "$etc/admin.token"

printf 'PUBLIC_BASE=%s\nPORT=%s\n' "$base" "$port" > "$etc/host.env"
chmod 0600 "$etc/host.env"

py="$(command -v "$python_bin")"
cat > "$unit" <<UNIT
[Unit]
Description=Vanyu universal private subscription converter & host
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=$service
Group=$service
UMask=0077
EnvironmentFile=$etc/host.env
ExecStart=$py -B $app/app.py --port \${PORT} --state-dir $state --token-file $etc/admin.token --public-base \${PUBLIC_BASE}
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=$state
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
MemoryMax=96M
TasksMax=32
CPUQuota=20%
Nice=10

[Install]
WantedBy=multi-user.target
UNIT

chmod 0644 "$unit"
systemctl daemon-reload
systemctl enable --now "$service"

"$python_bin" - "$port" <<'PY'
import json, sys, time, urllib.request
for _ in range(10):
    try:
        data = json.load(urllib.request.urlopen('http://127.0.0.1:' + sys.argv[1] + '/healthz', timeout=1))
        assert data == {"ok": True}
        print("Local health check passed.")
        break
    except Exception:
        time.sleep(0.4)
else:
    raise SystemExit("Local health check failed. Inspect service logs.")
PY

echo "Installed on loopback 127.0.0.1:$port."
echo "Configure your existing HTTPS reverse proxy to forward to http://127.0.0.1:$port/."
echo "Administrator token file: $etc/admin.token (keep private; never commit to Git)."
