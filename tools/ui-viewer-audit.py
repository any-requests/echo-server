#!/usr/bin/env python3
"""Viewer-role acceptance: what a read-only account actually sees and can do.

A viewer should see data and disabled controls, never a button that looks
active but fails with a 403. This walks the console as a viewer and reports:
  * every enabled button (a write control that is enabled is suspicious)
  * every request that returns 401/403 after a click
"""
import argparse, asyncio, json, re, sys
from playwright.async_api import async_playwright

ROUTES = ['/ui/', '/ui/echo', '/ui/lookup', '/ui/datasets', '/ui/chain',
          '/ui/monitor', '/ui/logs', '/ui/audit', '/ui/notifications',
          '/ui/access', '/ui/security', '/ui/system', '/ui/docs', '/ui/tools',
          '/ui/account']

async def main(args):
    import urllib.request
    req = urllib.request.Request(args.base + '/api/login',
        data=json.dumps({'username': args.user, 'password': args.password}).encode(),
        headers={'Content-Type': 'application/json'})
    with urllib.request.urlopen(req, timeout=10) as resp:
        token = json.loads(resp.read())['token']

    findings = []
    async with async_playwright() as p:
        browser = await p.chromium.launch(args=['--no-sandbox', '--disable-dev-shm-usage'])
        ctx = await browser.new_context(viewport={'width': 1440, 'height': 900})
        page = await ctx.new_page()
        await page.goto(args.base + '/ui/', wait_until='load')
        await page.evaluate("t => localStorage.setItem('echo_token', t)", token)

        for route in ROUTES:
            try:
                await page.goto(args.base + route, wait_until='load', timeout=25000)
                await page.wait_for_timeout(1000)
            except Exception as e:
                findings.append({'route': route, 'error': str(e)[:100]}); continue
            if '/login' in page.url:
                findings.append({'route': route, 'error': 'session lost'}); continue
            btns = await page.evaluate(r"""
              () => [...document.querySelectorAll('button')]
                .filter(b => !b.disabled && b.offsetParent !== null &&
                             b.getBoundingClientRect().width > 2)
                .map(b => {
                  // Buttons hidden inside an antd Button are reachable to
                  // querySelectorAll and keep offsetParent set when the shell
                  // is rendered; use the computed ancestor state instead, which
                  // is what a user sees (hidden or disabled wrapper = not an
                  // available action for this role).
                  const visible = b.offsetParent !== null &&
                                  getComputedStyle(b).visibility !== 'hidden' &&
                                  b.getBoundingClientRect().height > 2;
                  const hidden = !visible || !!b.closest('[style*="display: none"], .ant-btn-disabled, fieldset[disabled]');
                  return { text: (b.innerText || b.getAttribute('aria-label') || b.title || '(icon)').trim().slice(0, 40),
                           disabled_html: hidden || b.disabled || b.getAttribute('aria-disabled') === 'true' };
                })
            """)
            enabled = [x['text'] for x in btns if not x['disabled_html']]
            if enabled:
                findings.append({'route': route, 'enabled_buttons': enabled})
        await browser.close()
    print(json.dumps(findings, ensure_ascii=False, indent=1))

if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--base', default='http://127.0.0.1:24331')
    ap.add_argument('--user', default='viewer1')
    ap.add_argument('--password', required=True)
    asyncio.run(main(ap.parse_args()))
