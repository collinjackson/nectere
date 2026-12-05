#!/bin/sh
# Starts nectere-server as the unprivileged `nectere` user. Some hosts (Fly.io) mount the data volume
# owned by root: this gives /data to nectere first, then drops root for good before the server runs.
set -eu
# Everything the server writes (its SQLite files) is readable by its own user only.
umask 077
if [ "$(id -u)" = 0 ]; then
  data_dir=$(dirname "${NECTERE_DATA:-/data/server.db}")
  mkdir -p "$data_dir"
  chown -R nectere:nectere "$data_dir"
  chmod 700 "$data_dir"
  exec setpriv --reuid=nectere --regid=nectere --init-groups --inh-caps=-all -- /app/nectere-server "$@"
fi
exec /app/nectere-server "$@"
