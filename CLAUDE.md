# Proxy

Server component S6: the Server's one TLS listener in Remote mode. It forwards an allow-list of **46 routes (43 GET, 3 POST)** to the seven loopback services (DataFeeder 8703, NewsFeeder 8701, Screener 8705, EventHub 8704, Desk intake 8706, Registrar-Hub 8707, Predictor 8708, read-only) and nothing else. It authenticates nobody (P7), keeps no data, writes no access log (P8), fronts no admin function (P9). **Status 2026-12-06: built and tested offline against fake loopback upstreams; never run against the real services, never installed.** Spec: `~/FinnancialDaemon/Blueprints/docs/proxy.md` v0.4 (routes, refused list, rules P10 and P11) and `~/FinnancialDaemon/Blueprints/docs/server/proxy.md` (product, configuration, behaviour). Blueprint: `~/FinnancialDaemon/design.md` v2.1 section 4.6 S6 (frozen, never edited). If a doc and the code disagree, the code wins and the doc gets fixed, except the Blueprint, which always wins: stop and report.

Siblings (own repos, same conventions): DataFeeder, NewsFeeder, EventHub, Screener, Registrar, InfraSetup, under `~/FinnancialDaemon/`. The Proxy reaches the services over loopback HTTP only and never imports them. InfraSetup is not modified from here: `deploy/systemd/findaemon-proxy.service` is a template that InfraSetup installs.

## Layout
`src/finnproxy/`: `allowlist.txt` (literal copy of `docs/proxy.md` section 4) and `allowlist.py` (parser, route IDs DF/NF/SC/EH/DS/RG/PD, placeholder validators), `matcher.py` (request target to route, P10 `list` rule; pure), `config.py` (proxy.toml, every owner value required), `tlsctx.py`, `limits.py` (per-address token bucket, P11 lockout, connection and stream counters), `forward.py` (header allow-list, upstream head parsing), `server.py` (ThreadingHTTPServer over TLS, one request per connection, SSE pump), `errors.py`, `logsafe.py` (the only way to log), `stats.py`, `cli.py`. `tests/`: pytest, offline; `tests/harness.py` has fake upstream daemons and a running Proxy on loopback with a throw-away CA (needs the `openssl` CLI). `scripts/check_allowlist.sh BLUEPRINTS_DIR` compares the packaged allow-list with the spec before a release.

## Rules (do not weaken without asking)
- **The allow-list is the blueprint's, not ours:** it changes only through a spec revision of `docs/proxy.md` (P2, P5); a test compares it with the spec. Anything not listed is refused (403, or 404 for an unknown prefix).
- **No token handling (P7):** `Authorization` is forwarded untouched and never read, compared, stored or logged. Each token reaches only the daemon of its prefix.
- **P8:** nothing derived from a path, query, header, token, host, body or peer address is ever logged or put in the stats file. Log only through `logsafe.log_event` (fixed vocabulary). Do not add an access log, a debug mode or a handler that prints requests.
- **P10:** only `universe`, `priority`, `benchmarks` cross as `lists/{name}`; the `list` query parameter on NF2 and NF3 must name one of them; the list index, `levels` and `sources` stay refused. `coverage.mode` is required and `curated` is the only value.
- **No defaults for politics:** every limit, timeout, threshold and address is the owner's, required in `proxy.toml`; a missing key stops the start and is named. Never invent a number, not even for a test fixture that could leak into code (test values live in `tests/cfgfix.py` only).
- **Standalone and stdlib only:** no third-party import, no HTTP client library, no foreign database; outbound connections only to the configured loopback upstreams (a test enforces it). Adding a dependency (for example `h11`) needs the owner's yes.
- TLS only, `listen.address` one private IP, port at or above 1024. Secrets stay outside the repo; the key file must be mode 600 and owned by the service user. No live install, no push, no real network in tests.

## Environment
Python 3.12, always in `.venv`. Data lives outside the repo: `FINNPROXY_HOME` (default `$FINDAEMON_HOME/proxy`, else `~/.finnproxy`). Run tests with `.venv/bin/pytest`.

## Working style
Short, decision-oriented answers with a recommended option; say what was not verified. Do not commit or push unless asked.
