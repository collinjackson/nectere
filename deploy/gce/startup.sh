#!/bin/bash
# A nectere server on a Google Compute Engine VM (Debian): the published Docker image behind Caddy,
# which gets its TLS certificate from Let's Encrypt. Set as the VM's startup-script; it reads
# instance metadata `nectere-host` (the public name) and `nectere-owner-token`.
#
# It is safe to run again: it pulls the image and recreates a container only when its image changed
# or it is not running. A systemd timer runs it every 10 minutes, so each new `edge` image goes live.
set -euo pipefail
# One run at a time (the timer and a boot can overlap).
exec 9>/run/nectere-startup.lock
flock 9
M=http://metadata.google.internal/computeMetadata/v1/instance/attributes
md() { curl -sf -H 'Metadata-Flavor: Google' "$M/$1"; }
HOST=$(md nectere-host)
OWNER=$(md nectere-owner-token)
IMAGE=ghcr.io/collinjackson/nectere:edge
ORIGINS=$(md nectere-web-origins || echo https://nectere-web.web.app)
# Sessions live in memory: keep each account well inside an e2-micro's 1 GB.
STORE_MB=$(md nectere-session-store-mb || echo 200)

command -v docker >/dev/null || { apt-get update && apt-get install -y docker.io; }
systemctl enable --now docker
mkdir -p /var/lib/nectere /var/lib/caddy
docker network inspect nectere >/dev/null 2>&1 || docker network create nectere

# Re-run this script every 10 minutes.
if [ ! -f /etc/systemd/system/nectere-update.timer ]; then
  cat > /etc/systemd/system/nectere-update.service <<'UNIT'
[Unit]
Description=Update the nectere server to the latest published image
After=docker.service network-online.target
[Service]
Type=oneshot
ExecStart=/usr/bin/google_metadata_script_runner startup
UNIT
  cat > /etc/systemd/system/nectere-update.timer <<'UNIT'
[Unit]
Description=Check for a new nectere image every 10 minutes
[Timer]
OnBootSec=10min
OnUnitActiveSec=10min
[Install]
WantedBy=timers.target
UNIT
  systemctl daemon-reload
  systemctl enable --now nectere-update.timer
fi

running_image() { docker inspect -f '{{.Image}}' "$1" 2>/dev/null || true; }
is_running() { [ "$(docker inspect -f '{{.State.Running}}' "$1" 2>/dev/null)" = true ]; }

docker pull -q "$IMAGE" >/dev/null
want=$(docker image inspect -f '{{.Id}}' "$IMAGE")
# What the container runs with; a change to the image or to these recreates it.
config="$want $HOST $ORIGINS trust-proxy store=$STORE_MB $(echo -n "$OWNER" | sha256sum | cut -c1-16)"
if [ "$(running_image nectere)" != "$want" ] || ! is_running nectere || [ "$(cat /var/lib/nectere-run.conf 2>/dev/null)" != "$config" ]; then
  echo "nectere: starting $IMAGE ($want)"
  docker rm -f nectere >/dev/null 2>&1 || true
  docker run -d --name nectere --restart=always --network nectere -v /var/lib/nectere:/data \
    -e BIND=0.0.0.0 -e PORT=8799 -e NECTERE_DATA=/data/server.db -e "PUBLIC_URL=https://$HOST" \
    -e "NECTERE_WEB_ORIGINS=$ORIGINS" -e "NECTERE_OWNER_TOKEN=$OWNER" -e NECTERE_TRUST_PROXY=1 -e "NECTERE_SESSION_STORE_MB=$STORE_MB" \
    "$IMAGE" >/dev/null
  echo "$config" > /var/lib/nectere-run.conf
  docker image prune -f >/dev/null
fi

# Caddy: flush_interval -1 passes the live streams (server-sent events) through as they are written.
printf '%s {\n  reverse_proxy nectere:8799 {\n    flush_interval -1\n  }\n}\n' "$HOST" > /var/lib/caddy/Caddyfile.new
if ! cmp -s /var/lib/caddy/Caddyfile.new /var/lib/caddy/Caddyfile || ! is_running caddy; then
  mv /var/lib/caddy/Caddyfile.new /var/lib/caddy/Caddyfile
  docker rm -f caddy >/dev/null 2>&1 || true
  docker run -d --name caddy --restart=always --network nectere -p 80:80 -p 443:443 \
    -v /var/lib/caddy/Caddyfile:/etc/caddy/Caddyfile -v /var/lib/caddy/data:/data caddy:2 >/dev/null
else
  rm -f /var/lib/caddy/Caddyfile.new
fi
