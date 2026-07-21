#!/usr/bin/env bash
# S5 test harness. Generates honeypot traffic, then asserts rows land in pg.
#
# SSH is deliberately absent: that honeypot is the separate spectre-ssh-honeypot
# project, with its own database. This harness covers HTTP only.
set -euo pipefail

HTTP_PORT="${HTTP_PORT:-8081}"
PG_USER="${PG_USER:-hpcollector}"
PG_DB="${PG_DB:-honeypot}"

cd "$(dirname "$0")/.."

pg() { docker compose exec -T postgres psql -U "$PG_USER" -d "$PG_DB" "$@"; }

before=$(pg -tAc 'select count(*) from http_events;' | tr -d '[:space:]')
echo "==> rows before: ${before}"

echo "==> HTTP: hitting bait paths on :${HTTP_PORT}"
req() { curl -s -o /dev/null "$@"; }
req                            "http://localhost:${HTTP_PORT}/"
req                            "http://localhost:${HTTP_PORT}/admin"
req                            "http://localhost:${HTTP_PORT}/.env"
req                            "http://localhost:${HTTP_PORT}/phpmyadmin/"
# CVE-2021-41773 traversal. --path-as-is is REQUIRED: without it curl collapses
# the ../ segments itself and Apache only ever sees /etc/passwd, so the probe
# silently tests nothing. We expect a 404 — mod_cgi is gone, so we're immune.
req --path-as-is               "http://localhost:${HTTP_PORT}/cgi-bin/.%2e/.%2e/etc/passwd"
# Credential-stuffing POST — body captured to error log via mod_dumpio:
req -X POST -d 'username=admin&password=hunter2' \
                               "http://localhost:${HTTP_PORT}/admin/login"
expected=6
echo "    sent ${expected} requests."

# Vector batches before flushing, so poll rather than guessing at a sleep.
echo "==> Waiting for Vector to flush (up to 60s)..."
target=$(( before + expected ))
for _ in $(seq 60); do
  now=$(pg -tAc 'select count(*) from http_events;' | tr -d '[:space:]')
  [ "$now" -ge "$target" ] && break
  sleep 1
done

echo "==> Verifying rows in Postgres"
pg -c "SELECT ts, src_ip, method, uri, status FROM http_events
       ORDER BY ts DESC, uri LIMIT ${expected};"

now=$(pg -tAc 'select count(*) from http_events;' | tr -d '[:space:]')
delta=$(( now - before ))
if [ "$delta" -lt "$expected" ]; then
  echo "!!! FAIL: expected ${expected} new rows, got ${delta}." >&2
  echo "    Check: docker compose logs vector" >&2
  exit 1
fi

# The forged banner is the whole point of the deception; assert it too.
banner=$(curl -sS -D- -o /dev/null "http://localhost:${HTTP_PORT}/" \
         | sed -n 's/^[Ss]erver: *//p' | tr -d '\r')
case "$banner" in
  *2.4.49*) echo "==> banner OK: ${banner}" ;;
  *) echo "!!! FAIL: banner is '${banner}', expected a forged 2.4.49." >&2
     echo "    The version patch in apache/Dockerfile did not take." >&2
     exit 1 ;;
esac

echo "==> PASS: ${delta} new rows, banner forged. Pipe works end-to-end."
