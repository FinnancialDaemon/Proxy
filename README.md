# Proxy (S6)

The Finn Server's one TLS listener (Remote mode). It forwards the 46 routes of `Blueprints/docs/proxy.md` v0.4 section 4 (43 `GET`, 3 `POST`) to the seven loopback APIs and refuses everything else. Design: `Blueprints/docs/server/proxy.md`, bound by `design.md` v2.1 section 4.6 S6 (P1 to P11). **Status 2026-12-06: built and tested offline (fake loopback upstreams). Not run against the real services, not installed anywhere.**

## Install

```
./install.sh --with-tests      # .venv from requirements.lock (exact pins; no runtime dependency, stdlib only), editable install
./setup.sh                     # creates the data home, secrets/ (700) and run/; PRINTS the proxy.toml skeleton; writes no number, no certificate
.venv/bin/pytest               # offline; the TLS tests need the openssl CLI and skip without it
```

Commands: `finnproxy [--home DIR] serve | start | stop | status | reload | config check`. `config check` validates the file, the certificate and key, and asks each loopback upstream `GET /v1/health` (no token); it prints no secret. Exit codes: 0 done, 1 check or listener failed, 2 usage, 3 not running, 4 configuration refused.

## What it does

- Path prefix per service (`/datafeeder`, `/newsfeeder`, `/screener`, `/eventhub`, `/desk`, `/registrar`, `/predictor`), stripped before forwarding; method, path, query, body and `Authorization` unchanged. Only `Authorization`, `Accept`, `Content-Type` (the three POSTs), `Last-Event-ID` (EH2) are forwarded.
- Refused: every other method and route (403 `route_not_allowed`), unknown prefix or Host (404 `not_found`), a body where none is allowed or over its cap (413; EH5 1 KiB, SC9 and DS2 256 bytes), malformed framing (400).
- P10: public lists only; P11: after the configured number of upstream 401s from one address inside the configured window, that address is answered 429 `rate_limited` for the rest of the window.
- SSE (EH2) is relayed as it arrives, with per-address and total stream caps and dead-peer detection. One request per connection, `Connection: close` both ways.
- No access log; counters only in `run/stats.json`.

## Decisions and open items (nothing here was decided by the builder)

| Item | What this build does | Owner action |
| :--- | :--- | :--- |
| PENDING-DEP `h11` and asyncio (`docs/server/proxy.md` section 2) | **Not added.** Stdlib threads (`ThreadingHTTPServer` pattern) with `http.server` request parsing and explicit framing checks | Say yes to `h11` (then the server is re-based on it) or keep this |
| O1 health routes DS1, RG1 public | Kept public as the spec lists them | Confirm or drop |
| O2 P11 duration | The block lasts to the end of a fixed window opened by the first 401; `limits.auth_failure_window_s` and `limits.per_ip_auth_failures_per_minute` are required (threshold below the services' 10) | Set both numbers |
| O3 stream cap per user | Per source address only (`max_streams_per_ip`), plus a total | Confirm |
| O4 `GET /screener/v1/coverage` | Refused (and tested as refused) | Spec revision when the Screener route is final |
| Every limit, timeout, address, port, certificate | Required in `proxy.toml`, no default in code | Set them (`./setup.sh` prints the skeleton) |
| PENDING-CERT | The Proxy loads the pair you give it; it makes and renews none | Choose the source (private CA is the documented default) |

Deviations from `docs/server/proxy.md`, all toward fewer moving parts: threads instead of one asyncio loop; no keep-alive (the optional `client_idle_keepalive_s` key is not read); `Host` mismatch answers 404 `not_found` (the config comment in the doc says 421, its error table says 404); an upstream `Transfer-Encoding` answer is refused as 502 because the loopback daemons never chunk; duplicate `Authorization`, `Content-Type` or `Last-Event-ID` request headers are a 400.

## Operations (systemd, Ubuntu)

`deploy/systemd/findaemon-proxy.service` is a template modelled on `findaemon-screener.service` (InfraSetup fills `@USER@`, `@FINDAEMON_HOME@`, `@CODE_DIR@` and `@PROXY_ALLOW_NETWORKS@` and installs it; none of that is done here). `ExecReload` sends SIGHUP: config and certificate are re-read, a failed reload keeps the old ones. Not verified: any run under systemd, any Linux host, WSL2, the macOS firewall prompt.
