#!/usr/bin/env bash
# Run on the target host BEFORE `docker compose up -d --build`.
# Checks the things that actually bite on deploy. Exits non-zero on any FAIL.
set -uo pipefail
cd "$(dirname "$0")/.."

fail=0
ok()   { printf '  \033[32mOK\033[0m   %s\n' "$1"; }
warn() { printf '  \033[33mWARN\033[0m %s\n' "$1"; }
bad()  { printf '  \033[31mFAIL\033[0m %s\n' "$1"; fail=1; }

echo "== toolchain =="
command -v docker >/dev/null && ok "docker present ($(docker --version | cut -d, -f1))" \
                             || bad "docker not installed"
docker compose version >/dev/null 2>&1 && ok "compose v2 present" \
                             || bad "docker compose v2 not available"
docker info >/dev/null 2>&1 && ok "docker daemon reachable" \
                             || bad "cannot talk to docker daemon (permissions? add user to docker group)"

echo "== configuration =="
if [ -f .env ]; then
  ok ".env exists"
  # shellcheck disable=SC1091
  set -a; . ./.env; set +a
  case "${PG_PASS:-}" in
    ""|change_me_to_something_long_and_random)
      bad "PG_PASS is unset or still the .env.example placeholder" ;;
    *) [ "${#PG_PASS}" -ge 20 ] && ok "PG_PASS set (${#PG_PASS} chars)" \
                                || warn "PG_PASS is only ${#PG_PASS} chars; prefer 20+" ;;
  esac
else
  bad ".env missing — cp .env.example .env, then set a long PG_PASS"
fi

echo "== ports =="
listening() { (ss -ltn 2>/dev/null || netstat -ltn 2>/dev/null) | grep -q "[:.]$1 "; }
if listening 8081; then
  # Our own honeypot holding 8081 is fine — this script is safe to re-run.
  if docker ps --format '{{.Names}}\t{{.Ports}}' 2>/dev/null \
     | grep -q 'apache-honey.*:8081'; then
    ok "8081 held by our own apache-honey (stack already up)"
  else
    bad "8081 in use by something that is not this stack"
  fi
else
  ok "8081 free"
fi
listening 2222 && warn "2222 in use — that is specterpot's SSH honeypot, not ours" \
               || ok "2222 free (belongs to spectre-ssh-honeypot)"

echo "== host-gateway exposure =="
# Docker's per-network isolation does NOT cover the host gateway: a container on
# honeypot-net can reach <gateway>:<port> for anything bound to 0.0.0.0. A popped
# Apache pivots there. Neighbours should bind 127.0.0.1 instead.
# apache-honey is excluded: it is the honeypot, being public is the entire point.
exposed=$(docker ps --format '{{.Names}}\t{{.Ports}}' 2>/dev/null \
          | grep -E '0\.0\.0\.0:' | grep -v 'apache-honey' || true)
if [ -n "$exposed" ]; then
  warn "containers publishing on 0.0.0.0 — reachable from the honeypot network:"
  printf '       %s\n' "$exposed"
  warn "rebind these to 127.0.0.1:<port>:<port> unless they are meant to be public"
else
  ok "no containers published on 0.0.0.0"
fi

echo
[ "$fail" -eq 0 ] && echo "preflight PASSED — safe to: docker compose up -d --build" \
                  || echo "preflight FAILED — fix the above first"
exit "$fail"
