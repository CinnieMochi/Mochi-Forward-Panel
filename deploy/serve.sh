#!/usr/bin/env bash
# Gunicorn launcher.
#
# The bind address comes from PANEL_BIND in /etc/mochi-forward-panel.env so the
# same unit serves both access modes:
#   https  -> 127.0.0.1:8108   (Caddy terminates TLS in front of it)
#   http   -> 0.0.0.0:<port>   (panel reached directly on a public port)
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
RUN_DIR="${PANEL_RUN_DIR:-$ROOT/run}"
INTERNAL_SOCKET="${PANEL_INTERNAL_SOCKET:-$RUN_DIR/internal.sock}"
mkdir -p "$RUN_DIR"
chmod 700 "$RUN_DIR" 2>/dev/null || true
rm -f "$INTERNAL_SOCKET"
# umask 077 keeps the internal Unix socket (and the run dir above) private to
# the service user; it is never exposed on the network.
umask 077
exec "$ROOT/.venv/bin/gunicorn" \
    --config "$ROOT/deploy/gunicorn.conf.py" \
    --workers "${PANEL_WORKERS:-1}" \
    --threads "${PANEL_THREADS:-8}" \
    --bind "${PANEL_BIND:-127.0.0.1:8108}" \
    --bind "unix:${INTERNAL_SOCKET}" \
    --umask 0077 \
    --access-logfile - \
    --error-logfile - \
    wsgi:app
