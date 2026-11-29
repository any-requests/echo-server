#!/usr/bin/env python3
"""Smoke-test the console in a real browser: log in, visit every page, and fail
if any page renders nothing, logs a JS error, or has a failed request.

The Go test suite covers the server; nothing covered what the operator actually
sees. This drives the built console end to end. It needs Playwright and a Chromium
build (`pip install playwright && playwright install chromium`).

Usage:
    ./tools/console-smoke.py --base http://127.0.0.1:23231 \
        --user admin --password '<admin password>'

Exit code is 0 only when every page rendered with no console error and no failed
request. The JSON report goes to stdout so a failure names the page.
"""
import argparse
import asyncio
import json
import sys

from playwright.async_api import async_playwright

# Every console route in frontend/src/App.tsx. A route added there without a
# line here is not exercised; keep them in step.
PAGES = [
    "/ui/", "/ui/echo", "/ui/ip", "/ui/lookup", "/ui/datasets", "/ui/chain",
    "/ui/fingerprints", "/ui/monitor", "/ui/logs", "/ui/audit", "/ui/notifications",
    "/ui/users", "/ui/access", "/ui/security", "/ui/integrations", "/ui/system",
    "/ui/docs", "/ui/tools", "/ui/account",
]


async def main(args):
    report = []
    async with async_playwright() as p:
        # --no-sandbox is required where the sandbox cannot be created (CI
        # containers, some distros); the pages under test are this box's own.
        browser = await p.chromium.launch(args=["--no-sandbox", "--disable-dev-shm-usage"])
        ctx = await browser.new_context(viewport={"width": 1440, "height": 900})
        page = await ctx.new_page()
        errors, failed = [], []
        page.on("console", lambda m: errors.append(f"{m.type}: {m.text[:160]}") if m.type == "error" else None)
        page.on("pageerror", lambda e: errors.append(f"pageerror: {str(e)[:160]}"))
        page.on("requestfailed", lambda r: failed.append(f"{r.method} {r.url} {r.failure}"))

        await page.goto(args.base + "/ui/login", wait_until="load")
        await page.wait_for_timeout(1200)
        await page.fill("#username", args.user)
        await page.fill("#password", args.password)
        await page.click('button[type="submit"]')
        await page.wait_for_timeout(1800)
        if "/login" in page.url:
            print(json.dumps([{"page": "/ui/login", "status": "LOGIN-FAILED", "url": page.url}], indent=1))
            await browser.close()
            return 1

        for path in PAGES:
            e0, f0 = len(errors), len(failed)
            await page.goto(args.base + path, wait_until="load", timeout=20000)
            await page.wait_for_timeout(1200)
            text = (await page.inner_text("body")).strip()
            row = {
                "page": path,
                "chars": len(text),
                "errors": errors[e0:][:3],
                "failed": failed[f0:][:3],
            }
            row["status"] = "OK" if row["chars"] >= 200 and not row["errors"] and not row["failed"] else "FAIL"
            report.append(row)
        await browser.close()

    print(json.dumps(report, ensure_ascii=False, indent=1))
    bad = [r for r in report if r["status"] != "OK"]
    print(f"\n{len(report)} pages, {len(bad)} failed", file=sys.stderr)
    return 1 if bad else 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:23231")
    ap.add_argument("--user", default="admin")
    ap.add_argument("--password", required=True)
    args = ap.parse_args()
    sys.exit(asyncio.run(main(args)))
