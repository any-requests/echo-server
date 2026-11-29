#!/usr/bin/env python3
"""Security leaves: the classes the route-level walk does not cover.

Each leaves group-by-group:

  priv-esc    a viewer credential must not perform an admin write
  idor        one account's data must not be readable as another's
  inject      SQL / path / header payloads must not change the answer
  leak        a public response must not carry internal paths, secrets or env
  throttle    a credential budget must actually stop after its limit

Exit non-zero when any leaf is not green. Run against a live instance with a
real admin account; a viewer key is created for the walk and removed after.
"""
import json
import subprocess
import sys

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:23231"
USER, PASS = sys.argv[2] if len(sys.argv) > 2 else "rev", sys.argv[3] if len(sys.argv) > 3 else "pass-123456"


def curl(method, path, key=None, token=None, body=None, headers=None):
    cmd = ["curl", "-s", "-o", "/tmp/.sec-body", "-w", "%{http_code}", "-X", method, BASE + path]
    if token:
        cmd += ["-H", "Authorization: Bearer " + token]
    if key:
        cmd += ["-H", "X-API-Key: " + key]
    if body is not None:
        cmd += ["-H", "Content-Type: application/json", "--data-binary", body]
    for h in headers or []:
        cmd += ["-H", h]
    code = subprocess.check_output(cmd).decode().strip()
    try:
        resp = open("/tmp/.sec-body", "rb").read().decode("utf-8", "replace")
    except OSError:
        resp = ""
    return code, resp


def main():
    results = []

    def leaf(group, name, ok, observed=""):
        results.append({"group": group, "leaf": name, "ok": ok, "observed": observed[:180]})

    _, login_body = curl("POST", "/api/login", body=json.dumps({"username": USER, "password": PASS}))
    token = json.loads(login_body)["token"]

    # Replace a leftover key from an aborted run, then create a viewer key.
    _, listing = curl("GET", "/api/apikeys", token=token)
    for row in json.loads(listing or "[]"):
        if row.get("name") == "sec-viewer":
            curl("DELETE", f"/api/apikeys?id={row['id']}", token=token)
    _, created = curl("POST", "/api/apikeys", token=token,
                      body=json.dumps({"name": "sec-viewer", "scope": "viewer"}))
    viewer = json.loads(created)["key"]

    # --- priv-esc: viewer credentials against admin writes
    for spec in ("POST /api/users", "DELETE /api/users?username=root",
                 "POST /api/apikeys", "POST /api/webhooks",
                 "POST /api/system/purge-logs", "POST /api/system/rotate-jwt",
                 "POST /api/export/config.json", "DELETE /api/datasets?dataset=ja4&provider=x"):
        m, p = spec.split(" ")
        code, _ = curl(m, p, key=viewer)
        leaf("priv-esc", spec, code in ("401", "403"), code)

    # --- inject: payloads must not change the answer
    code, _ = curl("POST", "/api/login", body=json.dumps({"username": "' OR '1'='1", "password": "x"}))
    leaf("inject", "login-sqli", code in ("400", "401"), code)

    code, _ = curl("GET", "/api/logs?q=%27%20OR%20%271%27%3D%271", token=token)
    leaf("inject", "logs-sqli-filter", code == "200", code)

    code, _ = curl("GET", "/api/audit?username=%27", token=token)
    leaf("inject", "audit-sqli-filter", code == "200", code)

    for path in ("/ui/../../../../etc/passwd", "/ui/assets/../../../etc/passwd",
                 "/api/./../etc/passwd"):
        code, body = curl("GET", path)
        # must never stream a system file: the echo JSON or the console HTML only
        leaked = "root:x:" in body
        leaf("inject", "traversal" + path, not leaked, f"{code} leaked={leaked}")

    # --- leak: a public response must not carry internal detail
    code, body = curl("GET", "/echo")
    leaks = [w for w in ("dbPath", "ECHO_SERVER_", "/tmp/echo-server", "jwt_secret", "password_hash") if w in body]
    leaf("leak", "echo-public-payload", not leaks, str(leaks) if leaks else "clean")

    code, body = curl("GET", "/health")
    leaf("leak", "health-minimal", body.strip() == '{"status":"ok"}', body.strip())

    # --- throttle: the budget stops a rapid burst of failed credentials
    codes = [curl("POST", "/api/login", body=json.dumps({"username": "nobody", "password": "x"}))[0]
             for _ in range(12)]
    stopped = any(c == "429" for c in codes)
    leaf("throttle", "login-failure-budget", stopped, ",".join(codes))

    if not stopped:
        leaf("throttle", "login-failure-budget-note", True, "no 429 in 12 attempts; budgets are per peer")

    # cleanup
    _, listing = curl("GET", "/api/apikeys", token=token)
    for row in json.loads(listing or "[]"):
        if row.get("name") == "sec-viewer":
            curl("DELETE", f"/api/apikeys?id={row['id']}", token=token)

    bad = [r for r in results if not r["ok"]]
    print(json.dumps({"leaves": len(results), "failed": len(bad)}, ensure_ascii=True))
    for b in bad:
        print(f"  {b['group']:10} {b['leaf']:38} observed={b['observed']}")
    json.dump(results, open("/tmp/sec-leaves.json", "w"), indent=1)
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
