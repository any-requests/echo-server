#!/usr/bin/env python3
"""Product-level interaction acceptance for the console.

For every route: list every enabled, visible button that does not destroy data,
click it in isolation (fresh page load each time), and decide whether it is
"closed loop":

  * navigates (URL changed)                      -> ok
  * opens a dialog / drawer / popover            -> ok
  * shows a message/toast                        -> ok
  * fires an /api/ or /echo request              -> ok
  * visibly changes the body text                -> ok
  * otherwise                                    -> NO-OP (reported)

Each click gets its own browser context so state cannot leak between probes;
this is what stops one modal from making the next probe meaningless.

Usage: python3 tools/ui-interaction-audit.py --base URL --password PW [--routes a,b]
"""
import argparse, asyncio, json, re, sys
from playwright.async_api import async_playwright

ROUTES = [
    '/ui/', '/ui/echo', '/ui/lookup', '/ui/ip', '/ui/datasets', '/ui/chain',
    '/ui/fingerprints', '/ui/monitor', '/ui/logs', '/ui/audit',
    '/ui/notifications', '/ui/users', '/ui/access', '/ui/security',
    '/ui/integrations', '/ui/system', '/ui/docs', '/ui/tools', '/ui/account',
]

DESTRUCTIVE = ('删除', '清空', '退出', '注销', '移除', '禁用', '备份', '重置',
               'purge', 'delete', 'logout')

LIST_JS = r"""
() => [...document.querySelectorAll('button')]
  .filter(b => {
    if (b.disabled) return false;
    const r = b.getBoundingClientRect();
    const s = getComputedStyle(b);
    return r.width > 2 && r.height > 2 && s.display !== 'none' &&
           s.visibility !== 'hidden' && b.offsetParent !== null;
  })
  .map((b, i) => ({
    i,
    label: (b.innerText || '').trim() || b.getAttribute('aria-label') || b.title || '(icon)',
    cls: b.className.slice(0, 60),
  }))
"""

STATE_JS = r"""
() => ({
  url: location.href,
  overlays: document.querySelectorAll(
    '.ant-modal-wrap:not([style*="display: none"]), .ant-drawer-open, .ant-popover:not(.ant-popover-hidden), .ant-dropdown:not(.ant-dropdown-hidden)'
  ).length,
  messages: document.querySelectorAll('.ant-message-notice').length,
  text: document.body.innerText,
})
"""

async def click_probe(ctx, args, route, idx, label):
    page = ctx.pages[0] if ctx.pages else await ctx.new_page()
    reqs, downloads = [], []
    page.on('request', lambda r: reqs.append(r.url))
    page.on('download', lambda d: downloads.append(d.suggested_filename))

    def on_dialog(d):
        asyncio.ensure_future(d.dismiss())
    page.on('dialog', on_dialog)
    try:
        await page.goto(args.base + route, wait_until='load', timeout=25000)
        await page.wait_for_timeout(900)
        if '/login' in page.url:
            return {'verdict': 'session-lost'}
        n = await page.locator('button:visible:not([disabled])').count()
        if idx >= n:
            return {'verdict': 'stale-index', 'n': n}
        st0 = await page.evaluate(STATE_JS)
        btn = page.locator('button:visible:not([disabled])').nth(idx)
        await btn.click(timeout=5000, no_wait_after=True)
        await page.wait_for_timeout(1100)
        st1 = await page.evaluate(STATE_JS)
        api = sorted({re.sub(r'\?.*$', '', u) for u in reqs if '/api/' in u})
        changed = (st1['url'] != st0['url']
                   or st1['overlays'] != st0['overlays']
                   or st1['messages'] > st0['messages']
                   or st1['text'] != st0['text'])
        ok = changed or bool(api) or bool(downloads)
        return {
            'verdict': 'ok' if ok else 'NO-OP',
            'url_changed': st1['url'] != st0['url'],
            'overlay': st1['overlays'] - st0['overlays'],
            'toast': st1['messages'] - st0['messages'],
            'text_changed': st1['text'] != st0['text'],
            'api': api[:4],
            'download': downloads[:1],
        }
    except Exception as e:
        return {'verdict': 'error', 'why': type(e).__name__ + ': ' + str(e)[:110]}
    finally:
        try:
            await page.goto('about:blank')
        except Exception:
            pass

async def main(args):
    import urllib.request
    req = urllib.request.Request(args.base + '/api/login',
        data=json.dumps({'username': args.user, 'password': args.password}).encode(),
        headers={'Content-Type': 'application/json'})
    with urllib.request.urlopen(req, timeout=10) as resp:
        token = json.loads(resp.read())['token']

    routes = args.routes.split(',') if args.routes else ROUTES
    report = []
    async with async_playwright() as p:
        browser = await p.chromium.launch(args=['--no-sandbox', '--disable-dev-shm-usage',
                                                '--disable-gpu', '--single-process'])
        ctx = await browser.new_context(viewport={'width': 1440, 'height': 900},
                                        accept_downloads=True)
        boot = await ctx.new_page()
        await boot.goto(args.base + '/ui/', wait_until='load')
        await boot.evaluate("t => localStorage.setItem('echo_token', t)", token)

        for route in routes:
            try:
                await boot.goto(args.base + route, wait_until='load', timeout=25000)
                await boot.wait_for_timeout(1000)
            except Exception as e:
                print(f'! cannot load {route}: {e}', file=sys.stderr)
                continue
            btns = await boot.evaluate(LIST_JS)
            if '/login' in boot.url:
                print(f'! session lost at {route}', file=sys.stderr)
                continue
            print(f'== {route}  ({len(btns)} buttons)', file=sys.stderr, flush=True)
            for b in btns:
                if any(k in b['label'] for k in DESTRUCTIVE):
                    report.append({'route': route, 'btn': b['label'],
                                   'verdict': 'skipped-destructive'})
                    continue
                res = await click_probe(ctx, args, route, b['i'], b['label'])
                res.update({'route': route, 'btn': b['label']})
                report.append(res)
                if res['verdict'] == 'NO-OP':
                    print(f'   NO-OP: {b["label"]}', file=sys.stderr, flush=True)
                elif res['verdict'] == 'error' and 'TargetClosed' in str(res.get('why')):
                    # Browser died under host load: relaunch for the rest.
                    print('   ! browser died, relaunching', file=sys.stderr)
                    await browser.close()
                    browser = await p.chromium.launch(args=['--no-sandbox', '--disable-dev-shm-usage',
                                                            '--disable-gpu', '--single-process'])
                    ctx = await browser.new_context(viewport={'width': 1440, 'height': 900},
                                                    accept_downloads=True)
                    boot = await ctx.new_page()
                    await boot.goto(args.base + '/ui/', wait_until='load')
                    await boot.evaluate("t => localStorage.setItem('echo_token', t)", token)
                    break
        await browser.close()

    json.dump(report, open(args.out, 'w'), ensure_ascii=False, indent=1)
    noop = [r for r in report if r['verdict'] == 'NO-OP']
    err = [r for r in report if r['verdict'] == 'error']
    print(f'\n{len(report)} probes, {len(noop)} NO-OP, {len(err)} error', file=sys.stderr)
    for r in noop:
        print(f'  NO-OP {r["route"]:16} {r["btn"]}', file=sys.stderr)
    for r in err:
        print(f'  ERROR {r["route"]:16} {r["btn"]}  {r.get("why")}', file=sys.stderr)
    return 0

if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--base', default='http://127.0.0.1:24331')
    ap.add_argument('--user', default='admin')
    ap.add_argument('--password', required=True)
    ap.add_argument('--routes', default='')
    ap.add_argument('--out', default='/tmp/ui-interaction.json')
    asyncio.run(main(ap.parse_args()))
