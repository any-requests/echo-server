#!/usr/bin/env python3
"""Product-level UI acceptance: colour audit + interaction closure audit.

1) Colour audit — walk every console route, collect every rendered
   background/color/border colour (computed, not source text), and report any
   that are in the purple/violet/indigo hue band and that are too dark for a
   "light theme" brief.

2) Interaction audit — for every route, click every enabled button that does
   not navigate, and record whether anything observable happened (dialog,
   drawer, message/toast, URL change, visible text change, download, request).
   A button that produces nothing is a no-op and is reported.

Usage: python3 tools/ui-acceptance.py --base http://127.0.0.1:24331 --password ...
"""
import argparse, asyncio, colorsys, json, re, sys
from playwright.async_api import async_playwright

ROUTES = [
    '/ui/', '/ui/echo', '/ui/lookup', '/ui/ip', '/ui/datasets', '/ui/chain',
    '/ui/fingerprints', '/ui/monitor', '/ui/logs', '/ui/audit',
    '/ui/notifications', '/ui/users', '/ui/access', '/ui/security',
    '/ui/integrations', '/ui/system', '/ui/docs', '/ui/tools', '/ui/account',
]

# Collect computed colours from every visible element on the page.
COLOUR_JS = r"""
() => {
  const out = [];
  const seen = new Set();
  const push = (prop, val, tag, cls) => {
    if (!val) return;
    if (val === 'transparent' || val === 'rgba(0, 0, 0, 0)') return;
    const key = prop + '|' + val + '|' + tag;
    if (seen.has(key)) return;
    seen.add(key);
    const clsStr = (typeof cls === 'string') ? cls : '';
    out.push({prop, val, tag, cls: clsStr.slice(0,80)});
  };
  for (const el of document.querySelectorAll('body *')) {
    const r = el.getBoundingClientRect();
    if (r.width < 2 || r.height < 2) continue;
    const s = getComputedStyle(el);
    if (s.visibility === 'hidden' || s.display === 'none' || s.opacity === '0') continue;
    const tag = el.tagName.toLowerCase();
    push('color', s.color, tag, el.className);
    push('background-color', s.backgroundColor, tag, el.className);
    push('background-image', s.backgroundImage, tag, el.className);
    push('border-top-color', s.borderTopColor, tag, el.className);
    push('outline-color', s.outlineColor, tag, el.className);
    push('fill', s.fill, tag, el.className);
  }
  return out;
}
"""

def parse_colour(v):
    """Return (r,g,b,a) or None."""
    v = v.strip()
    m = re.match(r'rgba?\(([^)]+)\)', v)
    if m:
        parts = [p.strip() for p in m.group(1).replace('/', ' ').split(',')]
        if len(parts) < 3:
            parts = m.group(1).replace('/', ' ').split()
            parts = [p.strip() for p in parts]
        try:
            nums = [float(p) for p in parts[:4]]
        except ValueError:
            return None
        if len(nums) == 3:
            nums.append(1.0)
        return tuple(nums)
    m = re.match(r'#([0-9a-fA-F]{3,8})$', v)
    if m:
        h = m.group(1)
        if len(h) == 3: h = ''.join(c*2 for c in h)
        if len(h) == 6: h += 'ff'
        if len(h) != 8: return None
        return (int(h[0:2],16), int(h[2:4],16), int(h[4:6],16), int(h[6:8],16)/255)
    return None

def hue_band(rgb):
    r, g, b = [x/255 for x in rgb[:3]]
    h, s, v = colorsys.rgb_to_hsv(r, g, b)
    return h*360, s, v

PURPLE_HUE = range(240, 300)   # indigo/violet/purple band

def audit_colour(items, route):
    """Return findings: purple hues and dark surfaces."""
    purple, dark = [], []
    for it in items:
        rgb = parse_colour(it['val'])
        if not rgb: continue
        a = rgb[3]
        if a < 0.05: continue
        h, s, v = hue_band(rgb)
        # purple only matters when saturated enough to read as a colour
        if 240 <= h <= 300 and s >= 0.25 and v >= 0.15:
            purple.append((route, it['prop'], it['val'], it['tag'], it['cls']))
        # "light theme" breach: a large dark background block
        if it['prop'] in ('background-color','background-image') and v < 0.45 and s >= 0.0:
            dark.append((route, it['prop'], it['val'], it['tag'], it['cls']))
    return purple, dark

# Interaction probe: click buttons and see if anything observable changed.
PROBE_JS = r"""
() => {
  const btns = [...document.querySelectorAll('button')].filter(b => {
    const r = b.getBoundingClientRect();
    const s = getComputedStyle(b);
    return r.width > 2 && r.height > 2 && s.visibility !== 'hidden' &&
           s.display !== 'none' && !b.disabled && b.offsetParent !== null;
  });
  window.__probeBtns = btns;
  return btns.map(b => (b.innerText || b.getAttribute('aria-label') || b.title || '(icon)').trim().slice(0, 60));
}
"""

STATE_JS = r"""
() => ({
  url: location.href,
  dialogs: document.querySelectorAll('.ant-modal-wrap:not([style*="display: none"]), .ant-drawer-open, .ant-popover:not(.ant-popover-hidden)').length,
  messages: document.querySelectorAll('.ant-message-notice').length,
  textLen: document.body.innerText.length,
  text: document.body.innerText.slice(0, 4000),
})
"""

async def colour_audit(page, args):
    all_purple, all_dark = [], []
    for route in ROUTES:
        await page.goto(args.base + route, wait_until='load', timeout=20000)
        await page.wait_for_timeout(900)
        if '/login' in page.url:
            print(f'  ! session lost at {route}', file=sys.stderr); return None, None
        items = await page.evaluate(COLOUR_JS)
        p, d = audit_colour(items, route)
        all_purple += p
        all_dark += d
    return all_purple, all_dark

async def interaction_audit(page, args):
    findings = []
    for route in ROUTES:
        await page.goto(args.base + route, wait_until='load', timeout=20000)
        await page.wait_for_timeout(1000)
        labels = await page.evaluate(PROBE_JS)
        for idx, label in enumerate(labels):
            # Actions that would destroy data or log out: skip.
            low = label.lower()
            if any(k in label for k in ('删除','清空','退出','注销','移除','禁用','全量备份','备份')) or 'logout' in low:
                findings.append({'route': route, 'btn': label, 'verdict': 'skipped-destructive'})
                continue
            try:
                await page.goto(args.base + route, wait_until='load', timeout=20000)
                await page.wait_for_timeout(800)
                st0 = await page.evaluate(STATE_JS)
                btns = page.locator('button:visible:not([disabled])')
                n = await btns.count()
                if idx >= n:
                    continue
                b = btns.nth(idx)
                if not await b.is_visible():
                    continue
                reqs = []
                page.on('request', lambda r: reqs.append(r.url))
                await b.click(timeout=3000, no_wait_after=True)
                await page.wait_for_timeout(900)
                st1 = await page.evaluate(STATE_JS)
                page.remove_listener('request', lambda r: reqs.append(r.url))
                changed = (st1['url'] != st0['url'] or st1['dialogs'] != st0['dialogs']
                           or st1['messages'] > st0['messages'] or st1['textLen'] != st0['textLen'])
                api = [u for u in reqs if '/api/' in u or u.endswith('/echo')]
                findings.append({'route': route, 'btn': label,
                                 'verdict': 'ok' if (changed or api) else 'NO-OP',
                                 'changed': changed, 'api': api[:3]})
            except Exception as e:
                findings.append({'route': route, 'btn': label, 'verdict': 'error', 'why': str(e)[:120]})
            finally:
                try: await page.keyboard.press('Escape')
                except Exception: pass
    return findings

async def main(args):
    import urllib.request
    req = urllib.request.Request(args.base + '/api/login',
        data=json.dumps({'username': args.user, 'password': args.password}).encode(),
        headers={'Content-Type': 'application/json'})
    with urllib.request.urlopen(req, timeout=10) as resp:
        token = json.loads(resp.read())['token']

    async with async_playwright() as p:
        browser = await p.chromium.launch(args=['--no-sandbox','--disable-dev-shm-usage'])
        ctx = await browser.new_context(viewport={'width':1440,'height':900})
        page = await ctx.new_page()
        await page.goto(args.base + '/ui/', wait_until='load')
        await page.evaluate("t => localStorage.setItem('echo_token', t)", token)

        mode = args.mode
        if mode in ('all','colour'):
            print('=== colour audit ===', file=sys.stderr)
            purple, dark = await colour_audit(page, args)
            print(json.dumps({'purple': purple, 'dark': dark}, ensure_ascii=False, indent=1))
        if mode in ('all','interaction'):
            print('=== interaction audit ===', file=sys.stderr)
            f = await interaction_audit(page, args)
            print(json.dumps(f, ensure_ascii=False, indent=1))
        await browser.close()

if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--base', default='http://127.0.0.1:24331')
    ap.add_argument('--user', default='admin')
    ap.add_argument('--password', required=True)
    ap.add_argument('--mode', default='all', choices=['all','colour','interaction'])
    asyncio.run(main(ap.parse_args()))
