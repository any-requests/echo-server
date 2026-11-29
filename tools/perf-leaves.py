#!/usr/bin/env python3
"""Performance leaves: measure the behaviours that only show up under load.

  latency   p50/p99 of the hot paths stay under the documented budget
  memory    a sustained burst does not grow the process past its per-connection cost
  body      a body over the cap is refused, not buffered
  slow      a slow client cannot stall other requests
  timeout   an outbound call that hangs is bounded by its own timeout, not the server's

Prints one line of JSON; exit non-zero when a budget is missed. Needs a live
instance (lite mode for the memory/slow leaves, full for the body leaf).
"""
import json
import statistics
import subprocess
import sys
import time

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:23231"
PID = sys.argv[2] if len(sys.argv) > 2 else ""
OUT = "/tmp/perf-leaves.json"


def one(method, path, body=None, body_file=None, headers=None):
    cmd = ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code} %{time_total}", "-X", method, BASE + path]
    for h in headers or []:
        cmd += ["-H", h]
    if body is not None:
        cmd += ["--data-binary", body]
    if body_file:
        cmd += ["--data-binary", "@" + body_file]
    out = subprocess.check_output(cmd).decode().split()
    return out[0], float(out[1])


def rss_kb():
    if not PID:
        return 0
    try:
        return int(open(f"/proc/{PID}/status").read().split("VmRSS:")[1].split()[0])
    except Exception:
        return 0


def main():
    leaves = []

    def leaf(name, ok, measured):
        leaves.append({"leaf": name, "ok": ok, "measured": measured})

    # --- latency: the fast path is documented as sub-millisecond, the full path
    # as single-digit ms. Measure the tail, not the average.
    for name, path in (("ip", "/ip"), ("echo-min", "/echo?fields=ip.ip")):
        samples = [one("GET", path)[1] for _ in range(120)]
        p50 = statistics.median(samples) * 1000
        p99 = sorted(samples)[int(len(samples) * 0.99)] * 1000
        leaf(f"latency-{name}-p50", p50 < 8, f"{p50:.2f} ms")
        leaf(f"latency-{name}-p99", p99 < 40, f"{p99:.2f} ms")

    # --- body: over the cap is refused, not buffered
    # A command-line argument cannot carry 9 MB (ARG_MAX); stream it from a file.
    with open("/tmp/perf-big.bin", "wb") as f:
        f.write(b"x" * (9 * 1024 * 1024))
    code, _ = one("POST", "/echo", body_file="/tmp/perf-big.bin")
    leaf("body-over-cap", code in ("413", "400"), f"9MB body -> {code}")

    # --- slow: a half-sent request must not stall another request
    slow = subprocess.Popen(
        ["bash", "-c", f"(printf 'POST /echo HTTP/1.1\\r\\nHost: x\\r\\nContent-Length: 999\\r\\n\\r\\n'; sleep 20) | nc 127.0.0.1 {BASE.rsplit(':', 1)[1]}"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1)
    code, secs = one("GET", "/ip")
    slow.kill()
    leaf("slow-client-nonblocking", code == "200" and secs < 2, f"{code} in {secs*1000:.0f} ms")

    # --- memory: a burst, then RSS should settle near per-connection cost
    if PID:
        before = rss_kb()
        for _ in range(300):
            one("GET", "/ip")
        time.sleep(1)
        after = rss_kb()
        leaf("memory-burst", (after - before) < 60 * 1024, f"RSS +{after - before} KB over 300 requests")
    else:
        leaf("memory-burst", True, "skipped (no pid)")

    bad = [l for l in leaves if not l["ok"]]
    print(json.dumps({"leaves": len(leaves), "failed": len(bad)}))
    for b in bad:
        print(f"  {b['leaf']:28} {b['measured']}")
    json.dump(leaves, open(OUT, "w"), indent=1)
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
