#!/usr/bin/env bash
# Proxy setup: creates the data home (mode 750), secrets/ (mode 700) and run/ and PRINTS what is yours to decide.
# Mechanism here, politics yours: it writes no proxy.toml, no number, no certificate, no key; never starts anything. Re-runnable.
set -euo pipefail

usage() {
  cat <<'USAGE'
Usage: ./setup.sh [--home DIR] [--dry-run] [-h]

  --home DIR   data home (default: FINNPROXY_HOME, else $FINDAEMON_HOME/proxy, else ~/.finnproxy)
  --dry-run    say what would be created, create nothing
  -h, --help   this text

Creates <home>/ (750), <home>/secrets/ (700), <home>/run/ (750). Prints the proxy.toml skeleton and the next commands.
USAGE
}

die() { echo "error: $*" >&2; exit 2; }
HOME_ARG=""; DRY=0
while [ $# -gt 0 ]; do
  case "$1" in
    --home) [ $# -ge 2 ] || die "--home needs a directory"; HOME_ARG="$2"; shift ;;
    --dry-run) DRY=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "error: unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN="$ROOT/.venv/bin/finnproxy"
if [ "$DRY" -eq 0 ] && [ ! -x "$BIN" ]; then echo "error: $BIN not found; run ./install.sh first" >&2; exit 1; fi

if [ -n "$HOME_ARG" ]; then H="$HOME_ARG"
elif [ -n "${FINNPROXY_HOME:-}" ]; then H="$FINNPROXY_HOME"
elif [ -n "${FINDAEMON_HOME:-}" ]; then H="$FINDAEMON_HOME/proxy"
else H="$HOME/.finnproxy"; fi
case "$H" in "~"*) H="$HOME${H#\~}" ;; esac
case "$H" in /*) ;; *) H="$PWD/$H" ;; esac
G=(); [ -n "$HOME_ARG" ] && G+=(--home "$HOME_ARG")
CMD="$BIN"; [ ${#G[@]} -gt 0 ] && CMD="$BIN ${G[*]}"

if [ "$DRY" -eq 1 ]; then
  echo "dry run: would create $H (750), $H/secrets (700), $H/run (750); nothing else is written"
else
  ( umask 027; mkdir -p "$H" "$H/run" ); chmod 750 "$H" "$H/run"
  ( umask 077; mkdir -p "$H/secrets" ); chmod 700 "$H/secrets"
  echo "home:    $H (750)"; echo "secrets: $H/secrets (700), empty: this script writes no certificate and no key"
fi

cat <<EOT

Next steps (yours; none was run here):
  1. Certificate: a private CA run by you is the documented default (docs/server/proxy.md section 6, PENDING-CERT). Put the chain
     and the key in $H/secrets/; the key must be mode 600 and owned by the user that runs the Proxy.
  2. $H/proxy.toml (mode 600). EVERY value is yours; the program starts only when all of them are set and names what is missing.
     Skeleton (replace each <...>; the seven upstream ports are the services' own, nothing else has a default):

       [listen]
       address = "<one private IP: 10/8, 172.16/12, 192.168/16, 100.64/10, fc00::/7, fe80::/10, or loopback for tests>"
       port = <1024 or more>
       server_names = ["<the Host name clients use>"]
       [tls]
       cert_file = "$H/secrets/<chain.pem>"
       key_file = "$H/secrets/<key.pem>"
       min_version = "<1.2 or 1.3>"
       # client_ca_file = "..."   optional: require client certificates (P7 extra credential)
       [upstreams]
       datafeeder = "127.0.0.1:8703"
       newsfeeder = "127.0.0.1:8701"   # omit in the Minimal profile
       screener = "127.0.0.1:8705"
       eventhub = "127.0.0.1:8704"
       desk = "127.0.0.1:8706"
       registrar = "127.0.0.1:8707"
       predictor = "127.0.0.1:8708"
       [coverage]
       mode = "curated"
       public_lists = ["universe", "priority", "benchmarks"]
       [limits]     # all yours: per_ip_requests_per_minute, per_ip_burst, per_ip_auth_failures_per_minute (below 10),
                    # auth_failure_window_s (open item O2), max_connections_total, max_connections_per_ip,
                    # max_streams_total, max_streams_per_ip, header_bytes, request_line_bytes, query_bytes
       [timeouts]   # all yours: read_headers_s, read_body_s, upstream_connect_s, upstream_response_s,
                    # sse_write_timeout_s, sse_upstream_silence_s
       [runtime]
       stats_file = "stats.json"

  3. Check (read-only; calls only GET /v1/health of each loopback upstream, with no token):  $CMD config check
  4. Run:  $CMD serve   (foreground)   or   $CMD start     Reload: $CMD reload     Stop: $CMD stop     State: $CMD status
  5. Ubuntu: deploy/systemd/findaemon-proxy.service is a template (placeholders @USER@, @FINDAEMON_HOME@, @CODE_DIR@,
     @PROXY_ALLOW_NETWORKS@); InfraSetup installs it. Nothing here installs it.
EOT
