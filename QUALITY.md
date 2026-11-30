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

## What a green run does and does not mean

362 leaves across four gates (261 functional, 17 security, 7 performance, 77
interaction) is the current tree. The interaction list is generated from what a
browser actually rendered (every button, switch, tab bar and writable input on
each page) rather than from hand-picked samples. It means the behaviours above hold for the build under test, under the
conditions the tools create. It does not cover: console behaviour beyond the interactions above (row-level
action links that only exist once a page has data, and download dialogs), third-party upstream APIs under their
own outages, and load beyond the 100k-connection measurement in the README.
