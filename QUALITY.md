# Quality gates

Four tools drive the service's behaviour from the outside. Each is runnable
against a live instance, each exits non-zero when a leaf is not green, and each
prints one JSON line so a run can be compared with the previous one.

| Gate | Leaves | What it answers |
| --- | --- | --- |
| `tools/leaf-walk.py` | 262 | Does every route answer every behaviour class correctly (method guard, auth, malformed body, error path, happy path), **and does every verb it serves actually work**? |
| `tools/security-leaves.py` | 17 | Can a viewer escalate, can the filters be injected, does a public response leak, does the credential budget stop? |
| `tools/perf-leaves.py` | 7 | Tail latency, oversized-body refusal, slow-client isolation, RSS growth |
| `tools/console-interactions.py` | 77 | Does every console control do what it says: dialogs open, switches flip, inputs take text, tabs switch? |

**Build the frontend before running the Go suite.** `frontend/dist/` is
git-ignored, so a checkout without a build embeds a stale (or absent) UI and
`TestEmbeddedUIUsesUIBasePath` fails even though the code is fine:

```bash
(cd frontend && npm run build)   # writes /ui/assets/... into dist/
go test ./...
```

Plus the in-process suites:

```bash
go test ./... -count=1          # unit and integration
go test ./... -race -count=1    # concurrency
go test -bench . -benchmem      # hot-path benchmarks (hotpath_bench_test.go)
```

## Running the external gates

Start an instance with a known admin account, then:

```bash
./tools/leaf-walk.py     --base http://127.0.0.1:23231 --user admin --password '…' --report leaves.json
./tools/security-leaves.py http://127.0.0.1:23231 admin '…'
./tools/perf-leaves.py   http://127.0.0.1:23231 <server pid>
./tools/console-interactions.py --base http://127.0.0.1:23231 --user admin --password '…'
```

Each tool creates its own throwaway API keys (so the login throttle is never
in play) and removes them afterwards. `perf-leaves.py` takes the server's PID so
it can read RSS; without one the memory leaf is skipped.

`console-interactions.py` logs in once and reuses the token for all its leaves:
one login per leaf would spend the credential budget (30 per 15 minutes) on the
walk itself. If a Chromium process dies mid-walk it is restarted and the leaf
retried once.

## How the tree is built

`leaf-walk.py` reads `main.go`'s route table and the handler each route is
wrapped in, so the tree cannot drift from the code: a new route appears as
leaves on the next run without anyone editing the tool. The exemptions
(endpoints that legitimately accept any method, endpoints that take no body,
endpoints whose happy path needs a real resource) are listed in the tool with a
reason each, so a green run is an honest one rather than a filtered one.

## Backup confidentiality

`GET /api/system/backup` returns a complete database, which is what makes it
restorable - and therefore contains `api_token` and `jwt_secret` in clear.
`?encrypt=1` seals the snapshot with AES-256-GCM under a key HKDF-derived from
the server signing secret, so a file that leaves the operator's storage is
useless without that secret. Verified end to end: the unencrypted download is a
valid SQLite file with the secrets in clear, the encrypted one is opaque binary
(no `SQLite format` header) and round-trips to the exact bytes with the same
secret.

## Closed this round

- **Credential throttle keyed only on the client address.** Ten failed logins
  for a made-up username locked every account behind the same reverse proxy,
  the administrator's included. Failures are now charged to both
  `(client, account)` and the client as a whole (10 / 30, failures only); a
  made-up name no longer reaches another account's budget.
- **The TLS key was written to a predictable `/tmp` path with
  `os.WriteFile`**, which follows a planted symlink. `writeFileNoFollow` refuses
  to follow anything already there and retries a bounded number of times.
- **`ipclass.Classify` walked 14,804 prefixes linearly on every echoed
  request** (63 us hit / 191 us miss). It is indexed by first bytes now
  (59 ns / 1.7 us), with an equivalence test against the linear scan.
- **`POST /api/config` could erase a stored secret.** The console masks
  `api_token` / `ipinfo_token` as `***` for non-admins and the settings pages
  round-trip what they read; the IP-intel page in particular sent `""` for a
  masked token, so an admin saving that page silently cleared a token set
  elsewhere — and posting the literal `***` stored it as the secret. A value of
  `***` now means "keep the stored secret" (same contract as dataset headers);
  an explicit `""` still clears. Both the API and the two console pages are
  fixed, with tests.
- **The GitHub badge could show another repo's star count.** The cache was keyed
  only on time, so after an operator changed `github_repo` the badge served the
  previous repo's count for up to 30 minutes. The cache now records which repo
  the cached stars belong to; a switched repo misses the window, and a failed
  fetch never hands back a different repo's count.
- **`/api/metrics/summary` was O(dimensions × window).** It ran one `GROUP BY`
  per dimension (plus `COUNT(DISTINCT ip)`), each a full-window scan and temp
  b-tree sort: at 300k rows that was ~4 s per request and ~9.5 s with four
  concurrent dashboard refreshes. It is one pass now that tallies every
  dimension (and the hour buckets, from the `ts` string in Go rather than
  `strftime`) as it streams the rows: ~0.76 s at the same size, ~1.2 s for four
  concurrent. Adding a covering `(ts, dim)` index per dimension was rejected:
  it tripled the insert cost on the hot echo path.
- **The console offered admin-only notification actions to viewers.** After
  marking notifications read/clear became admin-only, the notification page
  still showed "mark read / clear" to every role, so a viewer's click failed
  with 403. The actions are gated on `canEdit` now.
- **The endpoint catalogue mislabelled `/api/notifications` POST/DELETE as
  `user`** while the handler refuses non-admins. Corrected to `admin`, and a
  test now cross-checks every catalogue auth label against the middleware the
  route table actually applies, so doc drift fails the build.
- **`access_log`, `log_max_rows`, `webhook_allow_private`, `agent_access` and
  `trusted_proxies` were missing from `/api/system/environment`**, so an
  operator reading the non-secret settings report could not see the values the
  docs promise. Added; `log_max_rows` is documented as a 6-hourly maintenance
  ceiling rather than an instant cap.

Part two of the penetration round closed these credential-exposure defects:

- **IP-provider credentials in the URL were returned in clear.** A provider
  URL like `https://user:token@host/x?ip={ip}` stores the token in its userinfo;
  `GET /api/ipproviders` returned the URL verbatim, so any authenticated user
  (viewer included) read the token. The dataset engine already masked URL
  userinfo — the IP-provider status did not. `iplookup.statusLocked` now
  replaces it with `***@`, matching the dataset contract. Test:
  `TestStatusMasksURLUserinfo`.
- **Webhook URL userinfo leaked in the list and the audit trail.** The webhook
  list returned `https://u:secret@host` verbatim, and `webhook.create` wrote the
  full URL into the audit `detail` (that trail is readable by the actor and by
  admins). Both now go through `maskURLUserinfo`. The stored row keeps the real
  URL because delivery needs it; only the reported copies are masked. Test:
  `TestWebhookListMasksURLUserinfo`.

Verified safe while probing those paths: delivery errors are already redacted by
Go's `url.Error` (`u:***@host`), so a failed delivery does not leak either.

This round also fuzzed the attacker-facing byte parsers (no `Fuzz` targets
existed): `FuzzParseClientHello` (~2.2M execs) and `FuzzH2SniffFeed` (~1.7M
execs) found no panic — the ClientHello and HTTP/2 sniffer parsers are
panic-safe, and the fuzzers remain as regression tests. A race-enabled live
instance survived 120×24-way mixed admin operations (config writes emitting
webhook fan-out, metrics scans, lookups) and 1000 concurrent `/echo` + `/ip`
requests with no `DATA RACE` and stable RSS.

Part three found two resource-exhaustion / retention defects (not credential
leaks) plus two flaky tests:

- **The HTTP/2 sniffer buffered CONTINUATION frames without bound.** A client
  could open one h2 connection and send CONTINUATION frames that never set
  END_HEADERS; `s.block` accumulated every payload with no cap, so one peer
  could make the server buffer unlimited bytes (verified: a 4 MB block grew
  past the 1 MB cap in a unit test, and a live 12 MB flood was held to a flat
  2360 kB RSS). PRIORITY frames had the same uncapped-append shape. Both are
  capped now (`maxH2FrameBuffer` for the header block, `maxH2PriorityEntries`
  for priorities); recording degrades to a missed fingerprint instead of
  unbounded memory. Test: `TestH2SniffConnBoundsContinuationAndPairedFrames`.
- **`audit_log` had no retention.** Unlike `query_log` (age purge + row
  ceiling) and `notifications` (500-row cap), the audit trail grew on every
  admin write forever, and every audit query scanned an ever-larger table.
  Added `audit_max_rows` (default 500k, `0` disables) trimmed by the six-hourly
  maintenance pass, exposed in `/api/config` and `/api/system/environment`.
  Tests: `TestTrimAuditCeiling{,ZeroDisables}`.
- **Two flaky tests under `-shuffle`.** `TestOnlyAdminsClearOrMarkNotifications`
  asserted an exact notification count while async webhook-delivery goroutines
  from other tests could call `Notify()` concurrently — now it checks the
  seeded row specifically. `TestLookupJA4_*` and `TestIdentifyClient_JA4DB*`
  assumed the embedded snapshot was the only JA4 provider, but the
  dataset-engine tests upsert custom providers onto the process-wide `ja4Mgr`;
  a shuffled run could see a leftover custom library shadow the embedded
  Chrome entry. They now `resetJa4(t)` first. Eight consecutive shuffled full
  runs are green.

## What a green run does and does not mean

362 leaves across four gates (261 functional, 17 security, 7 performance, 77
interaction) is the current tree. The interaction list is generated from what a
browser actually rendered (every button, switch, tab bar and writable input on
each page) rather than from hand-picked samples. It means the behaviours above hold for the build under test, under the
conditions the tools create. It does not cover: console behaviour beyond the interactions above (row-level
action links that only exist once a page has data, and download dialogs), third-party upstream APIs under their
own outages, and load beyond the 100k-connection measurement in the README.

The `datasets` package tests are order-dependent: they share the process-wide
file root (`os.TempDir()`) and leave background `Init` refresh goroutines
running, so `go test ./datasets -shuffle=on` can hang or fail when tests run in
an unusual order. CI runs the default order (no `-shuffle`), which is
reliably green. Order-dependencies the main package had are fixed (the JA4
lookup tests now reset the shared manager, and the metrics-summary test drains
the async log writer first), so `go test . -shuffle=on` is green; `datasets`
still needs the same treatment before shuffle can be enabled repo-wide.
