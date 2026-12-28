#!/usr/bin/env python3
"""Turn a capture of a terminal into an SVG picture for the documentation.

    tmux capture-pane -t NAME -p -e | python3 -I scripts/terminal_svg.py -o docs/images/x.svg

The picture has its own dark background, so it reads the same on a light and on a dark page. Lines
of boxes are drawn as shapes, so that they join whatever font the reader has. `--replace OLD=NEW`
changes a text, such as the path of a temporary folder; the line keeps its length, because the
difference is made up with spaces where the text ends. `--background` and `--foreground` are the
colors of a terminal other than the dark one, such as for a picture of a light theme.
"""

import argparse
import re
import sys
import unicodedata
from xml.sax.saxutils import escape

CELL_W, CELL_H, PAD = 8.4, 18, 12
BACK, FORE = "#1b1f24", "#c9d1d9"
BASIC = [
    "#484f58", "#ff7b72", "#56d364", "#e3b341", "#79c0ff", "#d2a8ff", "#56d4dd", "#c9d1d9",
    "#7d8590", "#ffa198", "#7ee787", "#f2cc60", "#a5d6ff", "#e2c5ff", "#87e8ee", "#f0f6fc",
]
# The arms of a box character: left, right, up, down.
LINES = {
    "─": "lr", "│": "ud", "┌": "rd", "┐": "ld", "└": "ru", "┘": "lu", "├": "udr", "┤": "udl",
    "┬": "lrd", "┴": "lru", "┼": "lrud",
    "━": "lr", "┃": "ud", "┏": "rd", "┓": "ld", "┗": "ru", "┛": "lu", "┣": "udr", "┫": "udl",
}
ROUND = {"╭": "rd", "╮": "ld", "╰": "ru", "╯": "lu"}
HEAVY = set("━┃┏┓┗┛┣┫")
SGR = re.compile(r"\x1b\[([0-9;:]*)m")
OTHER = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b\[[0-9;?]*[A-Za-ln-z]|\x1b[()][A-Z0-9]|[\x00-\x08\x0b-\x1a\x1c-\x1f]")


def indexed(n):
    if n < 16:
        return BASIC[n]
    if n < 232:
        n -= 16
        steps = (0, 95, 135, 175, 215, 255)
        return "#%02x%02x%02x" % (steps[n // 36], steps[n // 6 % 6], steps[n % 6])
    v = 8 + (n - 232) * 10
    return "#%02x%02x%02x" % (v, v, v)


def apply(style, codes):
    codes = [int(c or 0) for c in re.split("[;:]", codes)]
    i = 0
    while i < len(codes):
        c = codes[i]
        if c == 0:
            style.clear()
        elif c in (1, 2, 3, 4, 7):
            style[{1: "bold", 2: "dim", 3: "italic", 4: "under", 7: "reverse"}[c]] = True
        elif c == 22:
            style.pop("bold", None)
            style.pop("dim", None)
        elif c in (23, 24, 27):
            style.pop({23: "italic", 24: "under", 27: "reverse"}[c], None)
        elif 30 <= c <= 37 or 90 <= c <= 97:
            style["fg"] = BASIC[c - 30 if c < 90 else c - 82]
        elif 40 <= c <= 47 or 100 <= c <= 107:
            style["bg"] = BASIC[c - 40 if c < 100 else c - 92]
        elif c in (39, 49):
            style.pop("fg" if c == 39 else "bg", None)
        elif c in (38, 48):
            key = "fg" if c == 38 else "bg"
            if codes[i + 1] == 5:
                style[key] = indexed(codes[i + 2])
                i += 2
            else:
                style[key] = "#%02x%02x%02x" % tuple(codes[i + 2 : i + 5])
                i += 4
        i += 1


def cells(text):
    """The rows of the screen, each a list of (character, style)."""
    style, rows = {}, []
    for line in OTHER.sub("", text).split("\n"):
        row, at = [], 0
        for found in [*SGR.finditer(line), None]:
            end = found.start() if found else len(line)
            for char in line[at:end]:
                if unicodedata.combining(char):
                    continue
                row.append((char, dict(style)))
                if unicodedata.east_asian_width(char) in "WF":
                    row.append(("", dict(style)))
            if found:
                apply(style, found.group(1))
                at = found.end()
        rows.append(row)
    while rows and not "".join(c for c, _ in rows[-1]).strip():
        rows.pop()
    return rows


def replace(row, old, new):
    while True:
        plain = "".join(c or "\0" for c, _ in row)
        at = plain.find(old)
        if at < 0 or len(new) > len(old):
            return row
        end = at + len(old)
        # The rest of the word, such as a folder below, moves with the new text.
        tail = end
        while tail < len(row) and row[tail][0] not in (" ", "", "│", "┃", "║"):
            tail += 1
        style = row[at][1]
        kept = [(c, style) for c in new] + row[end:tail]
        kept += [(" ", row[tail - 1][1])] * (len(old) - len(new))
        row = row[:at] + kept + row[tail:]


def colors(style):
    fg, bg = style.get("fg", FORE), style.get("bg", BACK)
    if style.get("reverse"):
        fg, bg = bg, fg
    return fg, bg


def draw(rows, title):
    columns = max(len(r) for r in rows)
    width = round(columns * CELL_W + 2 * PAD)
    height = len(rows) * CELL_H + 2 * PAD
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" role="img">',
        f"<title>{escape(title)}</title>",
        f'<rect width="{width}" height="{height}" rx="8" fill="{BACK}"/>',
        "<g font-family=\"ui-monospace,SFMono-Regular,Menlo,Consolas,'DejaVu Sans Mono',monospace\" font-size=\"13.5\">",
    ]
    for y, row in enumerate(rows):
        top = PAD + y * CELL_H
        x = 0
        while x < len(row):
            bg = colors(row[x][1])[1]
            end = x + 1
            while end < len(row) and colors(row[end][1])[1] == bg:
                end += 1
            if bg != BACK:
                out.append(f'<rect x="{PAD + x * CELL_W:.1f}" y="{top}" width="{(end - x) * CELL_W:.1f}" height="{CELL_H}" fill="{bg}"/>')
            x = end
        run, start, look = "", 0, None

        def flush():
            if run.strip():
                fg, bold, dim, italic, under = look
                text = run.rstrip()
                extra = ' font-weight="bold"' if bold else ""
                extra += ' opacity="0.65"' if dim else ""
                extra += ' font-style="italic"' if italic else ""
                extra += ' text-decoration="underline"' if under else ""
                out.append(
                    f'<text x="{PAD + start * CELL_W:.1f}" y="{top + 13.5}" fill="{fg}" textLength="{len(text) * CELL_W:.1f}" '
                    f'lengthAdjust="spacingAndGlyphs" xml:space="preserve"{extra}>{escape(text)}</text>'
                )

        for x, (char, style) in enumerate(row):
            fg = colors(style)[0]
            left, mid = PAD + x * CELL_W, top + CELL_H / 2
            cx = left + CELL_W / 2
            shape = None
            if char in ROUND:
                thick = 1
                a, b = ROUND[char]
                ends = {"l": (left, mid), "r": (left + CELL_W, mid), "u": (cx, top), "d": (cx, top + CELL_H)}
                path = f"M{ends[a][0]:.1f} {ends[a][1]:.1f}Q{cx:.1f} {mid:.1f} {ends[b][0]:.1f} {ends[b][1]:.1f}"
                shape = f'<path d="{path}" stroke="{fg}" stroke-width="{thick}" fill="none"/>'
            elif char in "\u258c\u2590":
                at = left if char == "\u258c" else cx
                shape = f'<rect x="{at:.1f}" y="{top}" width="{CELL_W / 2}" height="{CELL_H}" fill="{fg}"/>'
            elif char in LINES:
                thick = 2.4 if char in HEAVY else 1
                ends = {"l": (left, mid), "r": (left + CELL_W, mid), "u": (cx, top), "d": (cx, top + CELL_H)}
                path = "".join(f"M{cx:.1f} {mid:.1f}L{ends[a][0]:.1f} {ends[a][1]:.1f}" for a in LINES[char])
                shape = f'<path d="{path}" stroke="{fg}" stroke-width="{thick}" stroke-linecap="square" fill="none"/>'
            elif char == "║":
                shape = f'<path d="M{cx - 1.5:.1f} {top}v{CELL_H}M{cx + 1.5:.1f} {top}v{CELL_H}" stroke="{fg}" stroke-width="1"/>'
            elif char == "█":
                shape = f'<rect x="{left:.1f}" y="{top}" width="{CELL_W}" height="{CELL_H}" fill="{fg}"/>'
            now = (fg, style.get("bold"), style.get("dim"), style.get("italic"), style.get("under"))
            # A run ends at a shape, at a change of style, at a gap of two spaces and at anything
            # that a font may draw at another width.
            odd = shape or ord(char or " ") > 0x2000
            gap = char == " " and run.endswith(" ")
            if odd or gap or now != look:
                flush()
                run, look = "", now
            if shape:
                out.append(shape)
            elif odd:
                run, start = char, x
                flush()
                run = ""
            elif not run:
                if char.strip():
                    run, start = char, x
            else:
                run += char
        flush()
    out.append("</g></svg>")
    return "\n".join(out) + "\n"


def main():
    global BACK, FORE
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("capture", nargs="?", help="a file with the capture (default: standard input)")
    parser.add_argument("-o", "--output", required=True)
    parser.add_argument("--title", default="chennai in a terminal")
    parser.add_argument("--replace", action="append", default=[], metavar="OLD=NEW")
    parser.add_argument("--background", default=BACK, metavar="#RRGGBB")
    parser.add_argument("--foreground", default=FORE, metavar="#RRGGBB")
    parser.add_argument("--rows", metavar="FIRST:LAST", help="keep these rows, counted from 0")
    args = parser.parse_args()
    BACK, FORE = args.background, args.foreground
    source = open(args.capture, encoding="utf-8") if args.capture else sys.stdin
    rows = cells(source.read())
    if args.rows:
        first, last = args.rows.split(":")
        rows = rows[int(first or 0) : int(last) if last else None]
    for pair in args.replace:
        old, new = pair.split("=", 1)
        rows = [replace(row, old, new) for row in rows]
    with open(args.output, "w", encoding="utf-8") as out:
        out.write(draw(rows, args.title))


if __name__ == "__main__":
    main()
