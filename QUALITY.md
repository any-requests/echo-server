# Quality gates

Three tools drive the service's behaviour from the outside. Each is runnable
against a live instance, each exits non-zero when a leaf is not green, and each
prints one JSON line so a run can be compared with the previous one.

| Gate | Leaves | What it answers |
| --- | --- | --- |
| `tools/leaf-walk.py` | 226 | Does every route answer every behaviour class correctly (method guard, auth, malformed body, error path, happy path)? |
| `tools/security-leaves.py` | 17 | Can a viewer escalate, can the filters be injected, does a public response leak, does the credential budget stop? |
| `perf-leaves.py` | 7 | Tail latency, oversized-body refusal, slow-client isolation, RSS growth |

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
```

Each tool creates its own throwaway API keys (so the login throttle is never
in play) and removes them afterwards. `perf-leaves.py` takes the server's PID so
it can read RSS; without one the memory leaf is skipped.

## How the tree is built

`leaf-walk.py` reads `main.go`'s route table and the handler each route is
wrapped in, so the tree cannot drift from the code: a new route appears as
leaves on the next run without anyone editing the tool. The exemptions
(endpoints that legitimately accept any method, endpoints that take no body,
endpoints whose happy path needs a real resource) are listed in the tool with a
reason each, so a green run is an honest one rather than a filtered one.

## Known open items

- **Credential throttle is keyed on the client address.** Thirty failed logins
  lock the resolved client for fifteen minutes. When every caller arrives
  through the same reverse proxy, one attacker can lock the console out. This
  is a policy decision (per-client vs per-account), not a code defect; it is
  recorded in `docs/function-tree.html` for a product decision.
- **The TLS key is written to a predictable `/tmp` path with `os.WriteFile`**,
  which follows a pre-existing symlink. A guarded writer exists in a parallel
  change and refuses the write; until it lands, the ledger records this as a
  finding.

## What a green run does and does not mean

It means the behaviours above hold for the build under test, under the
conditions the tools create. It does not cover: the browser UI beyond the
`tools/console-smoke.py` render check, third-party upstream APIs under their own
outages, and load beyond the 100k-connection measurement in the README.
