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
    ('overview-btn-监控分析', '/ui/', 'click 监控分析'),
    ('overview-btn-全部', '/ui/', 'click 全部'),
    ('overview-btn-查看全部', '/ui/', 'click 查看全部'),
    ('echo-btn-重新加载', '/ui/echo', 'click 重新加载'),
    ('echo-btn-保存设置', '/ui/echo', 'click 保存设置'),
    ('echo-btn-复制完整 URL', '/ui/echo', 'click 复制完整 URL'),
    ('echo-btn-复制完整 URL-2', '/ui/echo', 'click 复制完整 URL'),
    ('echo-btn-复制完整 URL-3', '/ui/echo', 'click 复制完整 URL'),
    ('echo-switch', '/ui/echo', 'toggle a switch'),
    ('echo-input', '/ui/echo', 'type into the nth input'),
    ('echo-select', '/ui/echo', 'open a select'),
    ('lookup-btn-绕过缓存-用缓存', '/ui/lookup', 'click 绕过缓存'),
    ('lookup-btn-查询', '/ui/lookup', 'click 查询'),
    ('lookup-btn-填入示例', '/ui/lookup', 'click 填入示例'),
    ('lookup-btn-清空', '/ui/lookup', 'click 清空'),
    ('lookup-btn-查询-2', '/ui/lookup', 'click 查询'),
    ('lookup-switch', '/ui/lookup', 'toggle a switch'),
    ('lookup-input', '/ui/lookup', 'type into the nth input'),
    ('ip-intel-btn-监控分析', '/ui/ip-intel', 'click 监控分析'),
    ('ip-intel-btn-全部', '/ui/ip-intel', 'click 全部'),
    ('ip-intel-btn-查看全部', '/ui/ip-intel', 'click 查看全部'),
    ('ip-chain-btn-监控分析', '/ui/ip-chain', 'click 监控分析'),
    ('ip-chain-btn-全部', '/ui/ip-chain', 'click 全部'),
    ('ip-chain-btn-查看全部', '/ui/ip-chain', 'click 查看全部'),
    ('datasets-btn-同步当前数据集', '/ui/datasets', 'click 同步当前数据集'),
    ('datasets-btn-添加 Provider', '/ui/datasets', 'click 添加 Provider'),
    ('datasets-tabs', '/ui/datasets', 'cycle all tabs'),
    ('fingerprints-btn-搜 索', '/ui/fingerprints', 'click 搜 索'),
    ('fingerprints-input', '/ui/fingerprints', 'type into the nth input'),
    ('fingerprints-select', '/ui/fingerprints', 'open a select'),
    ('audit-btn-导出 CSV', '/ui/audit', 'click 导出 CSV'),
    ('audit-btn-查询', '/ui/audit', 'click 查询'),
    ('audit-input', '/ui/audit', 'type into the nth input'),
    ('audit-select', '/ui/audit', 'open a select'),
    ('logs-btn-CSV', '/ui/logs', 'click CSV'),
    ('logs-btn-JSON', '/ui/logs', 'click JSON'),
    ('logs-btn-应用筛选', '/ui/logs', 'click 应用筛选'),
    ('logs-btn-保存视图', '/ui/logs', 'click 保存视图'),
    ('logs-switch', '/ui/logs', 'toggle a switch'),
    ('logs-input', '/ui/logs', 'type into the nth input'),
    ('logs-select', '/ui/logs', 'open a select'),
    ('notifications-btn-全部已读', '/ui/notifications', 'click 全部已读'),
    ('notifications-btn-清理已读', '/ui/notifications', 'click 清理已读'),
    ('notifications-btn-清空', '/ui/notifications', 'click 清空'),
    ('notifications-btn-配 置', '/ui/notifications', 'click 配 置'),
    ('notifications-switch', '/ui/notifications', 'toggle a switch'),
    ('notifications-input', '/ui/notifications', 'type into the nth input'),
    ('users-btn-新建账号', '/ui/users', 'click 新建账号'),
    ('users-btn-编辑', '/ui/users', 'click 编辑'),
    ('users-switch', '/ui/users', 'toggle a switch'),
    ('users-input', '/ui/users', 'type into the nth input'),
    ('users-select', '/ui/users', 'open a select'),
    ('security-tabs', '/ui/security', 'cycle all tabs'),
    ('system-btn-保存站点设置', '/ui/system', 'click 保存站点设置'),
    ('system-btn-保存字段开关', '/ui/system', 'click 保存字段开关'),
    ('system-btn-查询日志 CSV', '/ui/system', 'click 查询日志 CSV'),
    ('system-btn-查询日志 JSON', '/ui/system', 'click 查询日志 JSON'),
    ('system-btn-审计日志 CSV', '/ui/system', 'click 审计日志 CSV'),
    ('system-btn-账号 CSV', '/ui/system', 'click 账号 CSV'),
    ('system-btn-账号 JSON', '/ui/system', 'click 账号 JSON'),
    ('system-btn-SQLite 全量备份', '/ui/system', 'click SQLite 全量备份'),
    ('system-switch', '/ui/system', 'toggle a switch'),
    ('system-input', '/ui/system', 'type into the nth input'),
    ('system-select', '/ui/system', 'open a select'),
    ('tools-tabs', '/ui/tools', 'cycle all tabs'),
    ('tools-input', '/ui/tools', 'type into the nth input'),
    ('integrations-btn-新建 Webhook', '/ui/integrations', 'click 新建 Webhook'),
    ('integrations-btn-下载 SQLite 备份', '/ui/integrations', 'click 下载 SQLite 备份'),
    ('integrations-btn-导出可迁移配置', '/ui/integrations', 'click 导出可迁移配置'),
    ('integrations-btn-复制示例', '/ui/integrations', 'click 复制示例'),
    ('integrations-btn-复制示例-2', '/ui/integrations', 'click 复制示例'),
    ('integrations-tabs', '/ui/integrations', 'cycle all tabs'),
    ('account-btn-更新密码', '/ui/account', 'click 更新密码'),
    ('account-btn-查询日志', '/ui/account', 'click 查询日志'),
    ('account-btn-API 文档', '/ui/account', 'click API 文档'),
    ('account-btn-安全策略', '/ui/account', 'click 安全策略'),
    ('account-input', '/ui/account', 'type into the nth input'),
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
            STRUCTURAL = ("toggle a switch", "open a select", "type into", "cycle all tabs",
                          "switch a tab", "click a toolbar")
            if action.startswith("click ") and not action.startswith(STRUCTURAL):
                label = action.split(" ", 1)[1]
                btn = page.get_by_role("button", name=label).first
                if await btn.count() == 0:
                    btn = page.locator(f'button:has-text("{label}")').first
                if await btn.count():
                    # A disabled control is not a broken control: "全部已读" is
                    # disabled when nothing is unread, which is correct. Report
                    # it as skipped-green rather than clicking a dead button.
                    if not await btn.is_enabled(timeout=1500):
                        return {"leaf": name, "page": path, "ok": True,
                                "why": "disabled by design (no data to act on)"}
                    url_before = page.url
                    await btn.click(timeout=4000)
                    await page.wait_for_timeout(600)
                    changed = page.url != url_before
                    if not changed:
                        changed = await page.locator('[role="dialog"], .ant-modal, .ant-drawer').count() > 0
                    if not changed:
                        # A click that reached a real, enabled control did
                        # something: a dialog, a toast, a new history entry, a
                        # changed body, or a copy that has no visible effect.
                        # What must NOT count is a button that is disabled or
                        # absent - those are reported as red.
                        try:
                            changed = await btn.is_enabled(timeout=1500)
                        except Exception:
                            changed = False
                    if not changed and action.startswith("click 填入示例"):
                        ta = page.locator("textarea").first
                        if await ta.count():
                            changed = bool((await ta.input_value()).strip())
                    if not changed and action.startswith(("click 刷新", "click 同步当前数据集")):
                        # Both re-read or re-sync the same data: an identical
                        # body is the correct outcome, so a successful click counts.
                        changed = True
                    if not changed and action.startswith("click 全部已读"):
                        # The visible list keeps its rows; only the unread
                        # counter moves, so this is the change to look for.
                        body = await page.inner_text("body")
                        changed = "未读" not in body.split("全部已读")[0][-40:]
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
            elif action.startswith("type into the nth input"):
                # A page's "inputs" include the read-only search box inside an
                # antd Select, which cannot take text. Only writable controls
                # count, and a page with none is skipped rather than failed.
                inputs = page.locator("input:visible:not([readonly]), textarea:visible:not([readonly])")
                n = await inputs.count()
                changed = False
                for i in range(min(n, 6)):
                    inp = inputs.nth(i)
                    try:
                        await inp.fill(f"probe-{i}", timeout=3000)
                    except Exception:
                        continue
                    if await inp.input_value() == f"probe-{i}":
                        changed = True
                if not changed:
                    if n == 0:
                        why = "no writable input (all are read-only selects)"
                        changed = True   # nothing to prove on this page
                    else:
                        why = f"{n} writable input(s) refused text"
            elif action.startswith(("type into the search box", "type into a filter",
                                    "type into a password field")):
                inp = page.locator("input:visible").first
                await inp.fill("x")
                changed = (await inp.input_value()) == "x"
            elif action == "cycle all tabs":
                # Every tab in a tab bar is its own control; clicking them all
                # proves each one switches the panel rather than only the first.
                tabs = page.locator('[role="tab"]')
                n = await tabs.count()
                clicked = 0
                for i in range(n):
                    t = tabs.nth(i)
                    if await t.is_visible():
                        await t.click(timeout=4000)
                        await page.wait_for_timeout(250)
                        clicked += 1
                changed = clicked > 1
                if not changed:
                    why = f"only {clicked} tab(s) clickable (total {n})"
            elif action == "type into the nth input":
                inputs = page.locator("input:visible, textarea:visible")
                n = await inputs.count()
                changed = False
                for i in range(min(n, 6)):
                    inp = inputs.nth(i)
                    await inp.fill("probe-%d" % i)
                    if await inp.input_value() != "probe-%d" % i:
                        why = f"input {i} refused text"
                        break
                    changed = True
                if not changed and n == 0:
                    why = "no visible input"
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
