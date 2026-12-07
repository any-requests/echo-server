#!/usr/bin/env python3
"""Colour gate: fail if the console ships any purple/violet/indigo accent.

The console is a light theme with no purple. This guards the two places purple
creeps back in: hard-coded hex colours in source, and antd's preset `purple` /
`violet` / `magenta` tag colours. It does not need a running server.

Usage: python3 tools/colour-gate.py     (exit 0 = clean, 1 = violations)
"""
import colorsys
import pathlib
import re
import sys

SRC = pathlib.Path(__file__).resolve().parent.parent / 'frontend' / 'src'
HEX = re.compile(r'#([0-9a-fA-F]{3}|[0-9a-fA-F]{6})\b')

# Hue band that reads as purple/violet/indigo, and the saturation floor below
# which a colour is just grey and is not an accent.
BAND = (235, 305)
SAT_FLOOR = 0.20


def purple(hexstr):
    h = hexstr.lstrip('#')
    if len(h) == 3:
        h = ''.join(c * 2 for c in h)
    try:
        r, g, b = (int(h[i:i + 2], 16) / 255 for i in (0, 2, 4))
    except ValueError:
        return False
    hue, sat, _ = colorsys.rgb_to_hsv(r, g, b)
    return BAND[0] <= hue * 360 <= BAND[1] and sat >= SAT_FLOOR


def strip_comments(text):
    """Remove /* ... */ and // ... comments so a comment naming a forbidden
    hue (e.g. 'we replaced #5b5bd6') does not count as a violation."""
    text = re.sub(r'/\*.*?\*/', '', text, flags=re.S)
    text = re.sub(r'(^|\s)//.*$', '', text, flags=re.M)
    return text


def scan():
    problems = []
    for f in SRC.rglob('*'):
        if f.suffix not in ('.tsx', '.ts', '.css'):
            continue
        body = strip_comments(f.read_text(encoding='utf-8'))
        for n, line in enumerate(body.splitlines(), 1):
            for m in HEX.finditer(line):
                if purple(m.group(1)):
                    problems.append(f'{f.relative_to(SRC.parent)}:{n}: {m.group(0)}')
            for preset in ('"purple"', "'purple'", '"violet"', "'violet'",
                           '"magenta"', "'magenta'"):
                if preset in line:
                    problems.append(f'{f.relative_to(SRC.parent)}:{n}: preset {preset}')
    return problems


def main():
    bad = scan()
    if bad:
        print(f'{len(bad)} purple colour(s) found:', file=sys.stderr)
        for b in bad:
            print('  ' + b, file=sys.stderr)
        return 1
    print('colour gate: clean — no purple/violet/indigo accents', file=sys.stderr)
    return 0


if __name__ == '__main__':
    sys.exit(main())
