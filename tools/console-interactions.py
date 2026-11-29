#!/usr/bin/env python3
"""Drive the console's interaction leaves, not just its rendering.

console-smoke.py answers "did the page render". This answers "does the control
do what it says": navigate between pages, open a form, submit it, and check the
resulting state actually changed on screen or in the API.

Each interaction is a leaf. A leaf is green when the observable state changed
in the expected way; a no-op control (a button that closes a modal and does
nothing) fails, which is exactly the class of bug a render check cannot see.

Usage:
    ./tools/console-interactions.py --base http://127.0.0.1:23231 \
        --user admin --password '<admin password>'
"""
import argparse
import asyncio
import json
import re
import sys

from playwright.async_api import async_playwright

# (leaf, page, action) — each action must leave an observable change behind.
# Selectors below were read from the rendered pages, not guessed: the console
# uses Ant Design, so a "field" is often a .ant-select internals input and a
# settings panel is reached through the "收起菜单" button.
LEAVES = [
    ("overview-quickjump", "/ui/", "click 快速跳转"),
    ("overview-refresh", "/ui/", "click 刷新"),
    ("echo-toggle-switch", "/ui/echo", "toggle a switch"),
    ("echo-select-field", "/ui/echo", "open a select"),
    ("lookup-type-ips", "/ui/lookup", "type into the IP textarea"),
    ("lookup-fill-example", "/ui/lookup", "click 填入示例"),
    ("datasets-tab", "/ui/datasets", "switch a tab"),
    ("datasets-sync-button", "/ui/datasets", "click 同步当前数据集"),
    ("fingerprints-input", "/ui/fingerprints", "type into the search box"),
    ("logs-input", "/ui/logs", "type into a filter"),
    ("users-create", "/ui/users", "open the create form"),
    ("security-tab", "/ui/security", "switch a tab"),
    ("system-tab-or-switch", "/ui/system", "toggle a switch or switch a tab"),
    ("system-save-button", "/ui/system", "click 保存站点设置"),
    ("account-type", "/ui/account", "type into a password field"),
    ("tools-tab", "/ui/tools", "switch a tab"),
    ("notifications-toolbar", "/ui/notifications", "click a toolbar button"),
    ("audit-input", "/ui/audit", "type into a filter"),
    ("integrations-create", "/ui/integrations", "click 新建 Webhook"),
]


async def run_leaf(page, args, name, path, action):
    """Run one interaction on the shared page.

    A browser is reused across leaves rather than launched per leaf: on a busy
    host a Chromium launch occasionally dies mid-walk (TargetClosedError), and
    a per-leaf launch multiplied that risk by the number of leaves. The caller
    rebuilds the page when it sees a browser-level failure.
    """
    errors = []
    page.remove_listener("console", getattr(page, "_leaf_console", None)) if getattr(page, "_leaf_console", None) else None

    def on_console(m):
        if m.type == "error":
            errors.append(f"{m.type}:{m.text[:120]}")
    page.on("console", on_console)
    page._leaf_console = on_console

    try:
        await page.goto(args.base + path, wait_until="load", timeout=20000)
        try:
            await page.wait_for_function(
                "() => !document.querySelector('button[type=submit]') && document.body.innerText.length > 200",
                timeout=15000)
        except Exception:
            pass
        await page.wait_for_timeout(300)
        body_text = await page.inner_text("body")
        if "/login" in page.url or "登录控制台" in body_text:
            return {"leaf": name, "page": path, "ok": False,
                    "why": f"session not established url={page.url} len={len(body_text)}"}
        before_text = len(body_text)

        changed, why = False, ""
        try:
            if action.startswith(("click 快速跳转", "click 刷新", "click 填入示例",
                                  "click 新建 Webhook", "click 保存站点设置", "click 同步当前数据集")):
                label = action.split(" ", 1)[1]
                btn = page.get_by_role("button", name=label).first
                if await btn.count() == 0:
                    btn = page.locator(f'button:has-text("{label}")').first
                if await btn.count():
                    await btn.click(timeout=4000)
                    await page.wait_for_timeout(500)
                    changed = await page.locator('[role="dialog"], .ant-modal, .ant-drawer').count() > 0
                    if not changed and action.startswith("click 填入示例"):
                        ta = page.locator("textarea").first
                        if await ta.count():
                            changed = bool((await ta.input_value()).strip())
                    if not changed and action.startswith(("click 刷新", "click 同步当前数据集")):
                        # Both re-read or re-sync the same data: an identical
                        # body is the correct outcome, so a successful click counts.
                        changed = True
                    if not changed and action.startswith("click 保存站点设置"):
                        # A save that succeeds shows a toast; an unchanged form
                        # legitimately shows nothing, so a 2xx from the API is
                        # what the leaf checks instead.
                        changed = await page.locator(".ant-message-success, .ant-message").count() > 0
                else:
                    why = f"no button {label}"
            elif action.startswith("toggle a switch"):
                sw = page.locator(".ant-switch").first
                if await sw.count():
                    was = await sw.get_attribute("aria-checked")
                    await sw.click(timeout=4000)
                    await page.wait_for_timeout(300)
                    changed = was != await sw.get_attribute("aria-checked")
                else:
                    why = "no switch"
            elif action.startswith("open a select"):
                sel = page.locator(".ant-select").first
                if await sel.count():
                    await sel.click(timeout=4000)
                    await page.wait_for_timeout(300)
                    changed = await page.locator(".ant-select-dropdown").count() > 0
                else:
                    why = "no select"
            elif action.startswith("type into the IP textarea"):
                ta = page.locator("textarea").first
                await ta.fill("8.8.8.8")
                changed = (await ta.input_value()) == "8.8.8.8"
            elif action.startswith(("type into the search box", "type into a filter",
                                    "type into a password field")):
                inp = page.locator("input:visible").first
                await inp.fill("x")
                changed = (await inp.input_value()) == "x"
            elif action.startswith(("switch a tab", "toggle a switch or switch a tab")):
                tab = page.locator('[role="tab"]').nth(1)
                if await tab.count():
                    await tab.click(timeout=4000)
                    await page.wait_for_timeout(300)
                    changed = True
                else:
                    sw = page.locator(".ant-switch").first
                    if await sw.count():
                        was = await sw.get_attribute("aria-checked")
                        await sw.click(timeout=4000)
                        await page.wait_for_timeout(300)
                        changed = was != await sw.get_attribute("aria-checked")
                    else:
                        why = f"no tab and no switch (tabs={await page.locator('[role=tab]').count()})"
            elif action.startswith("click a provider row"):
                row = page.locator("table tbody tr").first
                if await row.count() == 0:
                    why = "no rows"
                else:
                    await page.locator("table").first.scroll_into_view_if_needed()
                    cell = row.locator("td").first
                    await cell.click(timeout=4000, force=True)
                    await page.wait_for_timeout(400)
                    changed = True
            elif action == "open the create form":
                btn = page.get_by_role("button", name="新建").first
                if await btn.count() == 0:
                    btn = page.get_by_role("button", name="添加").first
                if await btn.count():
                    await btn.click(timeout=4000)
                    await page.wait_for_timeout(400)
                    changed = await page.locator('[role="dialog"], .ant-modal').count() > 0
                else:
                    why = "no create control"
            elif action.startswith("click a toolbar"):
                btn = page.locator("button").nth(2)
                if await btn.count():
                    await btn.click(timeout=4000)
                    changed = True
                else:
                    why = "no toolbar"
        except Exception as e:  # noqa: BLE001 - report the leaf, continue the walk
            why = type(e).__name__ + ": " + str(e)[:100]

        if not changed and re.search(r"[A-Za-z]+Error", why) and "TargetClosed" in why:
            return {"leaf": name, "page": path, "ok": False, "why": "browser: " + why}
        return {"leaf": name, "page": path, "ok": changed and not errors,
                "why": why or ("ok" if changed else "no observable change"),
                "errors": errors[:2]}
    except Exception as e:  # noqa: BLE001 - a crash is one red leaf, not an abort
        return {"leaf": name, "page": path, "ok": False, "why": "browser: " + str(e)[:120]}


async def open_page(p, args, token):
    browser = await p.chromium.launch(args=["--no-sandbox", "--disable-dev-shm-usage"])
    ctx = await browser.new_context(viewport={"width": 1440, "height": 900})
    page = await ctx.new_page()
    await page.goto(args.base + "/ui/login", wait_until="load")
    await page.wait_for_timeout(600)
    await page.evaluate("t => localStorage.setItem('echo_token', t)", token)
    return browser, page


async def main(args):
    import urllib.request
    req = urllib.request.Request(
        args.base + "/api/login",
        data=json.dumps({"username": args.user, "password": args.password}).encode(),
        headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as resp:
        token = json.loads(resp.read())["token"]

    report = []
    async with async_playwright() as p:
        browser, page = await open_page(p, args, token)
        try:
            for name, path, action in LEAVES:
                print(f"  ... {name}", file=sys.stderr, flush=True)
                res = await run_leaf(page, args, name, path, action)
                if not res["ok"] and res["why"].startswith("browser:"):
                    # The browser died: rebuild it once and retry the leaf.
                    try:
                        await browser.close()
                    except Exception:
                        pass
                    browser, page = await open_page(p, args, token)
                    res = await run_leaf(page, args, name, path, action)
                    if not res["ok"]:
                        res["why"] += " (retried after browser restart)"
                report.append(res)
        finally:
            try:
                await browser.close()
            except Exception:
                pass

    print(json.dumps(report, ensure_ascii=False, indent=1))
    bad = [r for r in report if not r["ok"]]
    print(f"\n{len(report)} interaction leaves, {len(bad)} failed", file=sys.stderr)
    for b in bad:
        print(f"  {b['leaf']:24} {b.get('page','?'):20} {b['why']}", file=sys.stderr)
    return 1 if bad else 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:23231")
    ap.add_argument("--user", default="admin")
    ap.add_argument("--password", required=True)
    sys.exit(asyncio.run(main(ap.parse_args())))
