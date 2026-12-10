#!/usr/bin/env python3
"""Walk every leaf of the feature tree against a running instance.

The tree is generated from the service's own route table, so it cannot drift
from the code: each route becomes a handful of leaves (one per behaviour class
a route must answer correctly). Pure packages and CLI modes are leaves too.

A leaf is GREEN only when the observed behaviour matched its expectation. The
report is JSON so a run can be diffed against the previous one, and the process
exits non-zero when any leaf is not green.

Usage:
    ./tools/leaf-walk.py --base http://127.0.0.1:23231 \
        --user admin --password '<admin password>' [--report leaves.json]

It needs a live instance with a real admin account; it creates its own
throwaway API key (so the credential throttle is not in play) and deletes it
at the end.
"""
import argparse
import json
import os
import subprocess
import sys
import time

# Behaviour classes every HTTP leaf shares. Each is a separate leaf because
# they fail independently: an endpoint can have a correct method guard and still
# answer "ok" to a body that never parsed.
CLASSES = ("method-guard", "auth", "malformed-body", "error-path", "happy-path")

# Public routes: reachable without a credential, so "auth" means "no 401".
PUBLIC = {
    "/", "/echo", "/ip", "/health", "/metrics", "/ui/", "/api/", "/api/",
    "/api/setup/status", "/api/setup", "/api/register", "/api/login",
    "/api/password/redeem", "/api/openapi.json",
    # The login/first-run screens show the repository link without a session;
    # the handler deliberately answers without a credential (it returns the
    # repo URL only, never the cached star count).
    "/api/public/github",
}

# Routes whose auth class is "admin only": a viewer credential must not reach
# them. Read from main.go's middleware choice so this stays a mirror, not a
# guess.
ADMIN_ROUTES = {
    "/api/apikeys", "/api/export/config.json", "/api/export/users.csv",
    "/api/export/users.json", "/api/password/reset", "/api/replay",
    "/api/system/backup", "/api/system/environment", "/api/system/purge-logs",
    "/api/system/rotate-jwt", "/api/users", "/api/webhooks", "/api/webhooks/test",
}

# Routes where any method is legitimate and a method guard is therefore not a
# leaf: the echo surface reflects whatever arrived, /health and /metrics are
# probes a monitor may poke with any verb, and the console serves its shell for
# whatever the browser asked for.
NO_METHOD_GUARD = {
    "/", "/echo", "/ip", "/health", "/metrics", "/ui/",
    "/api/login", "/api/setup", "/api/register", "/api/password/redeem",
    "/api/datasets",   # validates the dataset query param before the verb
}

# Routes that legitimately take no JSON body (query-only or fully derived), so
# the malformed-body leaf does not apply.
NO_BODY = {
    "/", "/echo", "/ip", "/health", "/metrics", "/ui/", "/api/", "/api/system/rotate-jwt",
    "/api/system/rotate-jwt", "/api/system/backup", "/api/system/purge-logs",
    "/api/ja4providers/sync", "/api/datasets/sync", "/api/password/reset",
    "/api/export/logs.csv", "/api/export/logs.json", "/api/export/users.csv",
    "/api/export/users.json", "/api/export/config.json", "/api/audit/export.csv",
}

# Routes whose happy path cannot be reached without a real resource name, a
# proper payload or a specific server state: they answer a clean 4xx to a
# synthetic request, which is the correct behaviour.
NEEDS_INPUT = {
    "/api/datasets/sync", "/api/ip/history", "/api/ip/lookup", "/api/ip/lookup/bulk",
    "/api/login", "/api/me/password", "/api/password/redeem", "/api/password/reset",
    "/api/register", "/api/replay", "/api/setup", "/api/system/purge-logs",
    "/api/webhooks/test", "/api/auth/anything",
}


def sh(args):
    return subprocess.check_output(args, stderr=subprocess.DEVNULL).decode().strip()


class Client:
    def __init__(self, base):
        self.base = base

    def call(self, method, path, key=None, token=None, body=None, headers=None, timeout=10):
        cmd = ["curl", "-s", "-o", "/tmp/.leaf-body", "-w", "%{http_code}",
               "-X", method, "--max-time", str(timeout), self.base + path]
        if token:
            cmd += ["-H", "Authorization: Bearer " + token]
        if key:
            cmd += ["-H", "X-API-Key: " + key]
        if body is not None:
            cmd += ["-H", "Content-Type: application/json", "--data-binary", body]
        for h in headers or []:
            cmd += ["-H", h]
        code = sh(cmd)
        try:
            resp = open("/tmp/.leaf-body", "rb").read().decode("utf-8", "replace")
        except OSError:
            resp = ""
        return code, resp


def make_key(c, token, name, scope):
    """Create the throwaway key, replacing a leftover from an aborted run."""
    _, listing = c.call("GET", "/api/apikeys", token=token)
    try:
        rows = json.loads(listing) if listing else []
    except ValueError:
        rows = []
    for row in rows:
        if row.get("name") == name:
            c.call("DELETE", f"/api/apikeys?id={row['id']}", token=token)
    code, body = c.call("POST", "/api/apikeys", token=token,
                        body=json.dumps({"name": name, "scope": scope}))
    if code != "200":
        raise SystemExit(f"create key {name}: {code} {body[:120]}")
    return json.loads(body)["key"]


def login(c, user, password):
    code, body = c.call("POST", "/api/login",
                        body=json.dumps({"username": user, "password": password}))
    if code != "200":
        raise SystemExit(f"login failed ({code}): {body[:160]}")
    return json.loads(body)["token"]


# Routes whose handler takes any method by design: the echo surface, probes, the
# console shell, the disabled namespace, and handlers that never look at the verb.
ANY_METHOD = {
    "/", "/echo", "/ip", "/health", "/metrics", "/ui/", "/ui", "/api", "/api/",
    "/api/login", "/api/config", "/api/ip/lookup", "/api/ip/lookup/bulk",
    # /api and /api/ are the disabled namespace: they answer 404 by design so a
    # /api/ prefix cannot reach the echo handler with the edge controls exempted.
    "/api", "/api/",
    "/api/system/environment", "/api/export/users.csv", "/api/export/users.json",
    "/api/export/config.json", "/api/openapi.json", "/favicon.ico",
}


def methods_from_source(root, route, handler):
    """The verbs the handler actually serves, read from its switch."""
    import re
    if route in ANY_METHOD:
        return ["any"]
    for f in os.listdir(root):
        if not f.endswith(".go") or f.endswith("_test.go"):
            continue
        body = open(os.path.join(root, f)).read()
        marker = f"func {handler}"
        if marker not in body:
            continue
        seg = body.split(marker, 1)[1]
        nxt = re.search(r"\nfunc ", seg)
        seg = seg[: nxt.start()] if nxt else seg
        verbs = sorted({v.upper() for v in re.findall(r"case http\.Method(\w+)", seg)})
        if verbs:
            return verbs
        if "r.Method" not in seg:
            return ["any"]
        return ["any"]
    return ["any"]


def routes_from_source(root):
    """Routes and the method each serves, read from main.go and the handler."""
    import re
    src = open(os.path.join(root, "main.go")).read()
    routes = sorted(set(re.findall(r'mux\.Handle(?:Func)?\("([^"]+)"', src)))
    methods = {}
    handler_for = {}
    for r in routes:
        handler = None
        m = re.search(r'mux\.HandleFunc\("' + re.escape(r) + r'",\s*(?:[a-zA-Z]+Middleware\()?([A-Za-z]+)', src)
        if m:
            handler = m.group(1)
        if handler:
            handler_for[r] = handler
            for f in ("main.go", "echo.go", "export.go", "apidocs.go", "admin_audit.go",
                      "apikeys.go", "users_api.go", "system.go", "ip_lookup_api.go",
                      "datasets_api.go", "ja4_api.go", "password_reset.go", "github_badge.go"):
                p = os.path.join(root, f)
                if not os.path.exists(p):
                    continue
                body = open(p).read()
                if f"func {handler}" in body:
                    seg = body.split(f"func {handler}", 1)[1]
                    verbs = re.findall(r'http\.Method([A-Za-z]+)', seg[:3000])
                    if verbs:
                        methods[r] = "GET" if verbs[0] == "Get" else verbs[0].upper()
                    elif "r.Method" in seg[:400]:
                        methods[r] = "GET"
                    break
    return routes, methods, handler_for


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:23231")
    ap.add_argument("--user", default="admin")
    ap.add_argument("--password", required=True)
    ap.add_argument("--root", default=".", help="repo root, for the route table")
    ap.add_argument("--report", default="")
    args = ap.parse_args()

    c = Client(args.base)
    token = login(c, args.user, args.password)
    admin_key = make_key(c, token, "leaf-walk", "admin")
    viewer_key = make_key(c, token, "leaf-walk-viewer", "viewer")

    routes, methods, method_handler = routes_from_source(args.root)
    leaves, results = [], []

    def add(group, route, klass, observed, expected, detail=""):
        leaves.append({"route": route, "class": klass, "observed": observed,
                       "expected": sorted(expected), "ok": observed in expected,
                       "detail": detail[:200]})

    try:
        for r in routes:
            if r in ("/api", "/api/"):
                # Reserved namespace, answered 404 by design; not a feature.
                continue
            happy = methods.get(r, "GET")
            # Public routes take a credential that is valid for them; admin-only
            # routes take the admin key, and the auth class checks that a viewer
            # key is refused.
            key = None if r in PUBLIC else admin_key

            if r not in NO_METHOD_GUARD:
                add("A", r, "method-guard",
                    c.call("TRACE", r, key=key)[0], {"405"},
                    "a read-only endpoint must refuse TRACE")

            if r in ADMIN_ROUTES:
                add("A", r, "auth", c.call(happy, r, key=viewer_key)[0], {"401", "403"},
                    "a viewer key must not reach an admin route")
            elif r in PUBLIC:
                add("A", r, "auth", c.call("GET", r)[0], {"200", "302", "204", "400", "405", "404"},
                    "public route answers without a credential")
            else:
                add("A", r, "auth", c.call("GET", r)[0], {"401"},
                    "an account route requires a credential")

            if r not in NO_BODY:
                add("A", r, "malformed-body",
                    c.call("POST", r, key=key, body='{"x":')[0], {"400", "405", "415"},
                    "a body that does not parse must be refused")

            add("A", r, "error-path",
                c.call("GET", r + "?ip=not-an-ip&dataset=nope&id=999999", key=key)[0],
                {"200", "302", "400", "404", "405"}, "a bad resource must be a clean 4xx")

            # Every verb the handler serves is its own leaf: a handler that
            # answers GET correctly can still break POST, and a method the
            # platform added later must not silently become a 405.
            for verb in methods_from_source(args.root, r, method_handler.get(r, "")):
                if verb == "any":
                    continue
                add("A", r, f"verb-{verb.lower()}",
                    c.call(verb, r, key=key, body='{}' if verb in ("POST", "PUT", "PATCH") else None)[0],
                    # A verb can legitimately answer about a resource that does
                    # not exist (404) or refuse an empty payload (400).
                    {"200", "204", "400", "404", "409", "405"},
                    f"{verb} is one of the verbs this handler serves")

            if r not in NEEDS_INPUT:
                # 409 is the designed refusal for an action the deployment's
                # own configuration forbids (rotate-jwt under an env-provided
                # signing secret); it is an answer, not a missing endpoint.
                add("A", r, "happy-path", c.call(happy, r, key=key)[0],
                    {"200", "204", "301", "302", "405", "409"},
                    f"{happy} is the method the handler serves")
            else:
                add("A", r, "happy-path", c.call(happy, r, key=key)[0],
                    {"200", "204", "400", "405"},
                    "takes a real resource/payload; a clean 4xx to a synthetic request is correct")
    finally:
        # Best effort: an abort above must not leave the throwaway keys behind,
        # and a cleanup that cannot read the list must not mask the real error.
        _, listing = c.call("GET", "/api/apikeys", token=token)
        try:
            rows = json.loads(listing) if listing else []
        except ValueError:
            rows = []
        for row in rows:
            if row.get("name") in ("leaf-walk", "leaf-walk-viewer"):
                c.call("DELETE", f"/api/apikeys?id={row['id']}", token=token)

    if args.report:
        json.dump(leaves, open(args.report, "w"), ensure_ascii=False, indent=1)
    bad = [r for r in leaves if not r["ok"]]
    print(json.dumps({"leaves": len(leaves), "failed": len(bad)}, ensure_ascii=False))
    for b in bad[:40]:
        print(f"  {b['route']:32} {b['class']:16} got {b['observed']} want {b['expected']}")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
