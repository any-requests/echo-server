# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **Encrypted backups can be opened offline.** `tools/backup-open` (`make backup-open`) reverses the
  `?encrypt=1` chunked AES-256-GCM stream given the deployment's signing secret, so restoring no
  longer requires the running server. The console's security page now offers the encrypted download
  next to the plain one, and both READMEs document the restore command.
- **`Security` workflow.** `govulncheck` runs on every push/PR and weekly on a schedule (the stdlib
  is the one dependency with a moving advisory feed), and CodeQL analyses Go on every push.
- **Changing a password now ends every other session.** `users.password_changed_at` is compared
  against the JWT's `IssuedAt`, so a token minted before the change is refused; the change handler
  returns a fresh token for the client that made it.

### Fixed

- **Retention trimmed by `MAX(id) - limit` instead of by row count.** `query_log` and `audit_log`
  ids have gaps (the age-based purge and manual clears delete rows), so an id-arithmetic boundary
  removed far more than the ceiling asked for — with sparse ids it emptied the table. Both trims
  now pick the `(limit+1)`-th newest id and delete everything at or below it.
- **The IP-intel result cache appended a second slot on every refresh.** A refresh after expiry (or
  a `nocache` re-fetch) added another FIFO entry for the same key, which filled the 4096-slot FIFO
  and could evict an entry that had just been refreshed. A refresh now moves the key to the tail,
  keeping one slot per entry.
- **`client.spoofed` disappeared when the answer was "not spoofed"** (`omitempty`), so the console's
  crawler preset asked for `client.spoofed` and got nothing — indistinguishable from "not
  evaluated". The field is always present now.
- **A directly flushed log record could carry an empty `ts`.** `LogQueryDetailed` stamps the
  request time, but `writeQueryLogSync` and any future direct caller bypassed it; an empty
  timestamp breaks filtering, retention and the chart buckets.
- **Editing a dataset provider erased its command and URL credentials.** The status endpoint masks
  the shell command (it can embed an `Authorization` header) and the URL's userinfo/query token;
  the console saves an edit by POSTing that status back, and only the userinfo was inherited, so
  one edit persisted `***` as the command or `?apikey=***` and the provider stopped working. The
  command and credential-named query values now follow the same origin-bound "mask means keep"
  contract as headers.
- **Webhook and API-key actions that changed nothing were reported as success.** Toggling or
  deleting an id that no longer existed answered 200/204 and wrote an audit row with an empty
  name; both now answer 404. `webhook.update` / `webhook.delete` had no audit entry at all, and
  the manual test only audited on success.
- **The query log recorded the flush time, not the request time.** The batched writer stamped
  `time.Now()` when a batch committed, so a batch held behind a slow disk looked like a traffic
  burst several seconds after it happened; the request path now stamps each row.
- **`?days=` past the date range silently dropped the time filter.** `AddDate` overflowed to a
  year -5877584 cutoff, which matches every row, so an overflowing value returned the whole table;
  the guard now refuses an unrepresentable window.
- **Every OpenSSL-based client was identified as Java when its UA was unrecognised.** FFDHE groups
  are in OpenSSL's default group list (python-requests, curl), not Java's alone; Java is only named
  when the hello also has a short extension set, one key share and no ALPN.
- **JA4H used the first two letters of the method instead of the spec table.** WebDAV and WebSocket
  methods were wrong (`PROPFIND` → `pf`, `MKCOL` → `ml`, `PROPPATCH` → `pp`, `M-SEARCH` → `ms`,
  `COPY` → `cy`, `UNLINK` → `ui`; unknown → `00`), and the language field now follows the
  reference decoder's hex rule for non-alpha characters.
- **Auto-refresh re-queried stale filters.** The logs page polled with the filter set captured at
  mount, and the notification poll ignored the "unread only" switch when it re-ran: both now pass
  the current state explicitly.
- **A saved view could not be overwritten once the per-page cap was reached** — "delete one first"
  was the only escape. An overwrite of an existing view does not grow the table and now succeeds.
- **The config-export round-trip of an IP provider erased its stored credential.** The status
  endpoint masks the URL (`https://***@host/...?token=***`), the chain page toggles `enabled` by
  POSTing the whole status back, and `iplookup` had no "masked value means keep the stored one"
  contract for the URL — so one enable/disable persisted the mask as the real userinfo and query
  token and the provider stopped authenticating. The dataset engine already had this contract; both
  engines now share it, bound to the origin so a provider repointed at another host must re-enter
  the credential.
- **An encrypted backup was truncated to its first chunk.** `encryptingReader.Read` had a value
  receiver, so `io.Copy` kept re-sealing the first chunk on a fresh copy of the reader and returned
  only the first read's worth of bytes (512 for a fresh download). The unit test used a payload
  smaller than one chunk and never reached the second `Read`. Fixed with a pointer receiver and a
  multi-chunk test; verified end to end (a 2000-row database round-trips byte for byte).
- **`show_ja3=false` still returned the JA3 pair inside `client_hello`.** Only `tls.ja3_*` was
  cleared, so the documented toggle could not hide the fingerprint. Both copies are cleared now.
- **The console's IP-chain and dataset pages showed the consultation order backwards** and told
  operators "smaller number wins" while both engines sort descending. The pages now render the
  server's order and state "higher number wins" like the code.
- **On a fresh install the IP intelligence page claimed it was offline** (an unset
  `enable_online_geo` was read as offline while the backend treats it as `auto` and queries the
  providers), counted gated providers as running, and security checks that depend on masked values
  were scored as failures for viewers. Optional checks and not-visible ones no longer count against
  the score.
- **Example URLs pointed at the console's HTTP port**, where ClientHello / JA3 / JA4 are never
  captured. Permission, echo-settings, security and API-docs examples now use `/api/system`'s
  `https_port`.
- **Webhook delivery failures flooded the notification bell** with one identical row per attempt; a
  dead receiver subscribed to a busy event could bury the real security alerts. One notification per
  webhook per hour now, while the row's `last_status` still records every attempt.
- **`show_ja3`/`enable_http2` and other toggle descriptions that only apply after a restart** were
  presented as instant; the HTTP/2 one now says so explicitly.
- **The `toolchain` moved to Go 1.26.11** (`govulncheck` reported 17 standard-library
  vulnerabilities fixed in 1.26.6–1.26.11). After the bump the scan is clean.
- Small truth fixes in the console: dataset providers have an enable switch again and editing no
  longer forces `enabled:true`; built-in providers are described as fixed rather than "disable-able";
  the permission matrix, the user permission table and the login-throttle banner now match the
  middleware; saved log views round-trip their selection and show their owner; the log cards say
  "this page"; the 7-day trend labels include the date; batch lookup warns before hitting the 100
  limit; the account and integrations tables scroll on narrow viewports.


- **GHCR keeps only the newest three releases.** Every multi-arch push (Buildx with attestations)
  creates five package versions — the tagged index manifest, one child manifest per platform and one
  attestation manifest per platform — so the package grows by five versions per release. After a
  successful publish, `release.yml` runs `tools/ghcr-prune` (`make ghcr-prune` locally, a dry run
  unless `APPLY=1`) which groups those fragments back into releases and deletes the ones outside the
  newest three, keeping the `1`, `1.2` and `latest` aliases alive. The step runs with the workflow's
  own `GITHUB_TOKEN` — verified from a workflow that `packages: write` already grants list (200) and
  delete (204) on package versions — and never fails a release whose image is already published and
  verified.
  GHCR's container storage and bandwidth are currently free (GitHub's Packages billing docs, "free
  for public packages"), but the retention window keeps the package's version list from growing
  without bound and keeps the delete step working today if that policy ever changes.

### Fixed

- **A containerised deployment in HTTPS-only or moved-port layouts reported `unhealthy` forever.**
  The image's `HEALTHCHECK` was `wget http://127.0.0.1:23231/health`, so with `HTTP_PORT=0` (the
  documented way to run without the plain listener, and the layout the README's HTTPS-only example
  uses) the probe dialled a closed port and Docker marked the container unhealthy on every check;
  with `-e HTTP_PORT=8080` it dialled the wrong port. The binary now answers
  `echo-server healthcheck`, which reads the same `PORT`/`HTTP_PORT` environment the server does,
  tries the always-on HTTPS listener first and falls back to plain HTTP. Verified for the default
  ports, `HTTP_PORT=0`, and `HTTP_PORT=8080`, all reporting `healthy`.
- **Container image tags now match the version the binary reports.** `docker/metadata-action`'s
  `{{version}}` strips the tag's leading `v`, so release `v1.0.3` publishes the image as `1.0.3`
  (not `v1.0.3`), while the Dockerfile was built with `github.ref_name` (`v1.0.3`), leaving
  `/api/system` disagreeing with the image tag. The build now passes the same `{{version}}` the
  tags use. RELEASING.md's `docker pull …:v1.0.0` example was wrong for the same reason and now
  shows `1.0.0`.
- **A prerelease tag no longer overwrites `latest`.** `v1.3.0-rc1` used to publish `1.3`, `1` and
  `latest`, silently redirecting every `docker pull …:latest` from the last stable release to a
  release candidate. A prerelease now publishes only its own version tag.

### Added

- **The release job verifies the published image instead of trusting the push.** After the image
  is on GHCR it pulls the multi-arch manifest back, asserts `linux/amd64` and `linux/arm64` are
  present, starts the amd64 image the way the README tells an operator to, and checks `/health`,
  `/ui/`, `/ip`, the HTTPS `/echo` JA4, the `/api/system` version and commit, and that the baked
  `echo-server healthcheck` agrees with the running container. A release that pushes but cannot run
  now fails the job.
- **The release fails if the GHCR package is not publicly pullable.** GHCR creates the package
  private on the first publish no matter what the repository's visibility is, so a "successful"
  release could still leave `docker pull` answering `unauthorized` for every operator. The job
  requests an anonymous token and performs an unauthenticated `docker pull`; if either is refused
  it fails with the exact UI path to flip the package to Public.
- `make docker-smoke` runs the image end to end locally (console, `/ip`, version injection, and
  the health probe with the defaults, `HTTP_PORT=0` and a moved plain port), which mirrors what CI's
  Docker job enforces.

## [1.0.3] - 2026-11-24

### Added

- **Releases publish a container image to GHCR, so deploying is a pull.** `release.yml` now has an
  `image` job that builds `linux/amd64` and `linux/arm64` with Buildx and pushes
  `ghcr.io/any-requests/echo-server` under `v1.2.3`, `1.2`, `1` and `latest`. GHCR is free for
  public repositories and the job authenticates with the default `GITHUB_TOKEN` (`packages: write`),
  so no extra secret is needed. README (both languages) and the site now show
  `docker run … ghcr.io/any-requests/echo-server:latest` instead of a local `docker build`, and
  document that the container runs as UID 10001 — a named volume gets the right ownership, a
  bind-mounted host directory must be `chown 10001:10001` first (verified: binding a root-owned
  directory made the container exit with `unable to open database file`).

### Fixed

- **The site's hero sample is a real response.** It advertised `"spoofed": false`, but `spoofed` is
  `omitempty` and is only emitted when the UA and TLS disagree — so a honest curl never shows it. The
  sample now shows `source` and `matches`, which the server really returns (checked against a live
  `/echo`), and its `curl` line uses `-sk`, because a fresh install serves a self-signed certificate.
  Every other figure on the site was re-checked against a running instance: the `AS15169` /
  `datacenter` pairing reproduces for `8.8.8.8`, `ja4_r`/`ja4_o` are emitted as documented, and the
  throughput table matches `tools/loadtest`.

## [0.0.1] - 2026-11-20

### Added

- `anycast` in the normalized IP-intel fields (ipinfo.io supplies it); when true, city/coordinates are not
  meaningful and should not be used for location.
- Oracle's official public IP ranges in the embedded datacenter table (~1.1k prefixes added).
- Akamai's actually-announced IPv4 prefixes (AS20940/16625/32787/21342/36183, merged to 3.6k CIDRs)
  in the embedded datacenter table; the table now holds ~14.8k prefixes.
- **Explicit IP location lookup**: `GET /api/ip/lookup?ip=…` and `POST /api/ip/lookup` (up to 100
  addresses, `nocache` to bypass the result cache), `POST /api/ip/lookup/bulk` (plain-text batch), and
  `GET /api/ip/history?ip=…` (whether that address called `/echo`). A single address returns the bare
  IP object; several return `{count, answered, results}` in input order. Invalid literals, private
  addresses and offline mode explain themselves instead of returning an empty object.
- Console page **IP 定位查询** (`/ui/lookup`): single/batch input, map preview, connection and privacy
  tags, per-IP query-log history.

- **Multi-source JA4 client database**: the embedded library now fuses the JA4DB crowd snapshot
  (~1.6k fingerprints / ~320k submissions) with FoxIO's curated `ja4plus-mapping.csv`. Curated names add
  malware C2 and tunnel fingerprints no submission database carries — Cobalt Strike, Sliver, Qakbot,
  IcedID, Lumma, Pikabot, Darkgate, SoftEther, ngrok — which report `family: "malware"` / `"tunnel"`.
  Matches also carry the OS/library context their submissions recorded (`client.os`, `client.library`,
  `client.fused`). `tools/ja4dbgen` rebuilds both sources in one run and pins the snapshot to its last
  full commit (the moving `@main` ref now serves a truncated file).
- **Client identification is persisted**: `query_log` stores `client_name`, `client_family`,
  `client_source`, `ja4`, `ja3`, `user_agent` and `spoofed` for every echo request, so the log page can
  filter by client family / spoof state / fingerprint and the metrics summary reports `top_clients`,
  `by_family`, `top_ja4`, `spoofed` and `unnamed`. New indexes cover those columns.
- **HTTP/2 fingerprint** (`http2` in the echo response): SETTINGS ids/values in wire order, rep PRIORITY
  frames, and this request's pseudo-header order, rendered in the Akamai `SETTINGS|PRIORITY|PSEUDO`
  format. The server now advertises `h2` in ALPN and runs `golang.org/x/net/http2` itself so the frames
  Go's `net/http` discards can be recorded (`enable_http2=false` pins HTTP/1.1-only).
- GitHub repo badge in the console header (links to the repository, shows its star count). The star
  count is cached for 30 minutes server-side and in the browser, and a failed fetch keeps the last
  value; the repo is configurable with `github_repo`.
- SQLite indexes for the hot query shapes: `query_log(ts)`, `query_log(ip)`,
  `query_log(connection_type, country)`, `audit_log(username)`, `audit_log(action)`,
  `notifications(read, ts)`, `api_keys(key_hash)`, `webhooks(enabled)`, `saved_views(page)`.
- The console bundle is split: pages load lazily per route and the vendor stack is a separate
  cacheable chunk (first load drops from 1421 KB / 447 KB gzip to 821 KB / 262 KB gzip).
- `redact_sensitive_headers` (default on): the echo response masks `Authorization`, `Cookie`,
  `Set-Cookie`, `Proxy-Authorization`, `X-Api-Key`, `X-Api-Token`, `X-Auth-Token` and `X-Csrf-Token`
  values (`Bearer ***` keeps the scheme). Turn it off only when debugging token handling.
- Graceful shutdown on `SIGINT`/`SIGTERM`: stop accepting, drain in-flight requests for up to 15s,
  close SQLite, then exit. Previously the process died immediately on signal.
- Login / setup / register are throttled per TCP peer (10 failures or 30 attempts per 15 min),
  independent of the echo limiter and immune to `X-Forwarded-For` rotation.

- **Lite build** (`ECHO_SERVER_LITE=1`): runs with no database at all — no SQLite, no users, no datasets,
  no admin API, no query log. Serves `/ip`, `/echo`, `/health` and `/metrics`; everything else answers
  404. Published as its own release (plain semver tags `1.x.y`, `.goreleaser-lite.yaml`) so the artifacts never mix
  with the full product. Verified at **100,000 concurrent connections, 0 failures, 230k+ rps, ~713 MB RSS**
  on a 32-core host.
- **README**: copy-paste prompts for AI agents (Claude Code / Codex / any shell agent) that install,
  start, test and audit the service, each with explicit acceptance tests; English and 简体中文 kept in
  sync, English is the default.
- **Release pipeline**: the full release now smoke-tests the built binary (`/ip`, `/echo`, console page,
  `/api/login`) before publishing; CI gained a lite-mode smoke test (no database, `/ui` and `/api` 404).

- **Password recovery** (previously missing entirely): an admin can issue a one-time, 30-minute
  reset token from *用户管理* (plaintext shown once, SHA-256 stored, single use, reissue supersedes),
  and the user redeems it at `/ui/` under **忘记密码？**; plus an offline
  `./echo-server -reset-password -user <name>` for the locked-out case, which needs local database
  access, re-enables a disabled account, and audits as `password.reset.offline`.

- **MCP server** (`echo-server mcp`): an in-binary Model Context Protocol server over stdio that exposes
  all capabilities as agent tools — health, own egress IP, self fingerprint (client/JA3/JA4/h2/spoof),
  IP lookup, JA4 search, query-log audit, traffic stats, provider health, and admin-only password-reset
  issuance. It is a client of the running deployment, so auth/audit/rate-limit/query-log semantics are
  unchanged; no MCP SDK dependency (JSON-RPC 2.0 is implemented directly).
- **Claude Code skill** (`skills/echo-server/SKILL.md`): when to use each MCP tool, how to read
  `spoofed` / `connection_type` / `anycast`, and common tasks.

- **Agent access policy** (`agent_access`): admins choose whether MCP tools and `/ip` are `public`,
  need any `token` (default) or need an `admin_token`, independently of `/echo`'s `require_token`.
  Refusals carry `WWW-Authenticate` plus a JSON body naming the policy and where to change it.
- **Fixed**: `/ip` was registered bare and bypassed `require_token` entirely; it now runs through the
  agent gate, which defaults to credential-required.

### Security

- **SSRF fixed**: IP-provider and dataset `remote` URLs are now validated against loopback, RFC 1918,
  link-local (including the cloud metadata address `169.254.169.254`) and other non-public ranges, at
  save time and again at dial time (which also closes DNS rebinding). Redirects are re-checked per hop.
  New `safeurl` package is the single policy both engines use.
- **Arbitrary file read fixed**: `file` data sources were passed straight to `os.ReadFile`, so an admin
  (or a viewer mistakenly promoted) could read `/etc/passwd`, `/proc/self/environ` or an SSH key through
  the dataset API. File providers are now confined to a data directory (`ECHO_SERVER_DATA_DIR`, default
  the dataset cache dir), with symlink-escape and `..` traversal rejected.
- **Username enumeration fixed**: an unknown username returned in ~0.4 ms while a known one took ~30 ms,
  a 60x timing difference that revealed which accounts exist. Authentication now performs the same
  PBKDF2 work for a missing account.
- `/ip` no longer bypasses `require_token` (it runs through the `agent_access` gate).

### Changed

- Default ports are now **23231** (plain HTTP / console) and **23232** (HTTPS / TLS echo) instead of
  8080/8443, which collide with most local dev servers and proxies. `PORT` and `HTTP_PORT` still
  override them; the Docker image, CI, docs and `make loadtest` were updated to match.

### Performance

- **`GET /ip` fast path**: returns only the caller's egress IP (`{"ip":"…"}` or `?format=text` for the
  bare address), skipping TLS parsing, fingerprinting, geolocation and the query log. Measured 127k rps
  at 1,000 connections (plain HTTP, loopback) versus 6.8k for the full `/echo` before tuning.
- **Config values are cached in memory.** `GetConfig` used to be a SQLite SELECT on every call — the
  echo handler reads ~15 keys per request — which capped `/echo` throughput at ~1.3k rps.
- **Query-log writes are batched** into 256-row transactions by one writer goroutine instead of a
  synchronous insert per request; the request path never blocks on disk.
- **Per-request access logging is opt-in** (`access_log=true`); it was writing tens of MB to stderr per
  minute under load.
- HTTP server timeouts (`ReadHeaderTimeout`, `IdleTimeout`, `MaxHeaderBytes`) and SQLite
  `journal_mode=WAL` + `busy_timeout` + a bounded pool.

### Fixed

- Echo rate limiting and IP allow/deny rules now charge the TCP peer bucket as well as the claimed
  client address, so rotating a spoofed `X-Forwarded-For` no longer bypasses the limiter or the
  allowlist.
- The echo body is capped at 8 MB even when `body_limit_kb` is left at 0 (previously unbounded:
  the handler reads the whole body into memory).
- The embedded datacenter table no longer contains a `23.0.0.0/8` entry. That single prefix classified
  every address in 23.0.0.0/8 as `datacenter`, including AT&T, Comcast, Charter, TELUS and Ooredoo
  consumer lines; it is replaced with Akamai's announced prefixes.
- Carrier-operated AWS Wavelength blocks (Verizon/BT/... subscriber space) and AWS China blocks
  (routed to China Mobile/Unicom/Telecom subscribers) are excluded from the datacenter table, so
  carrier traffic is not mislabelled as hosting.
- The `colo` org keyword was tightened to `colocation`: `colo` matched ordinary street addresses such
  as ipwho.is's `org` field "234, Galle Road, Colombo 4", mislabelling a Sri Lankan mobile carrier
  as a datacenter.

- A failed online lookup is no longer cached for `geo_cache_ttl`; a transient timeout/rate-limit cannot blank
  an IP's geolocation for 24 hours.
- ipinfo.io's two-letter `country` is now normalized to an English country name, matching the other providers;
  `country_code` stays the ISO alpha-2 code.
- Documentation no longer claims high-precision/street-level accuracy: measured accuracy and limits are
  documented, with city-level results explicitly marked as best-effort.

## [1.0.0] - 2026-11-12

First public release. One self-contained Go binary with the React console embedded via
`//go:embed`, published for linux/darwin/windows on amd64/arm64.

### Added

- **Echo endpoint** — reflects method, path, headers, body, HTTP version, TLS metadata, client IP and
  geolocation; per-request `format` (`json`/`text`) and `fields` selection via query or header;
  admin-configurable `show_*` field switches.
- **TLS ClientHello capture** — per-connection, fragmentation-safe; raw bytes (base64/hex), SNI, ALPN,
  cipher suites, extensions, supported versions/groups, GREASE detection, plus **JA3**, **JA4**,
  **JA4_r**, **JA4_o** and **JA4H**.
- **Client identification** — combined TLS/JA3/JA4/user-agent/header-set verdicts (curl, wget,
  python-requests, aiohttp, httpx, Node, Java, Go, OpenSSL, Chromium, …) with UA-spoof detection,
  confidence, candidates and evidence notes.
- **Data-source engine** — priority-ordered `embedded` / `file` / `remote` / `command` providers for
  the `ja4`, `datacenter_cidr`, `residential_proxy_cidr` and `datacenter_orgs` datasets; ETag
  revalidation, on-disk cache, mtime hot reload, masked credentials and a generic admin API/UI.
- **IP intelligence** — offline CIDR/org classification, plus an ordered `builtin` / `http` /
  `command` lookup chain (ipwho.is → ip-api.com → ipinfo.io), field mapping, per-provider stats and
  a chain-test endpoint.
- **Admin console** (`/ui/`) — React + Ant Design, 18 pages: overview, echo settings, IP intel,
  data sources, lookup chain, JA4 library, monitoring, query logs, audit trail, notifications,
  users, access control, security, integrations/webhooks, system settings, API docs and a toolbox.
- **Account system** — first-run setup wizard, JWT sessions, `admin`/`viewer` roles, PBKDF2-SHA256
  passwords, registration toggle, disabled-account token revocation, last-admin protection.
- **Security controls** — named API keys (`X-API-Key`, SHA-256 at rest, scoped/expiring), shared
  token, IP allow/deny rules, echo rate limiting, request body cap, CORS, security headers,
  maintenance mode, log retention, JWT rotation, SQLite backup, audit trail and signed webhooks.
- **Operations** — Prometheus `/metrics`, metrics summary API, OpenAPI 3.0.3 document, CSV/JSON
  exports, saved log views, in-app notifications, request replay.
- **Build & release** — `Makefile`, `//go:embed` single binary, GoReleaser (6 platform targets,
  archives, checksums), GitHub Actions CI and tag-triggered releases, Dockerfile.

[Unreleased]: https://github.com/any-requests/echo-server/compare/v1.0.3...HEAD
[1.0.3]: https://github.com/any-requests/echo-server/releases/tag/v1.0.3
[0.0.1]: https://github.com/any-requests/echo-server/releases/tag/v0.0.1
[1.0.0]: https://github.com/any-requests/echo-server/releases/tag/v1.0.0
