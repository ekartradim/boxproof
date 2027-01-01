"""Draws the README diagram. Run `python3 docs/diagrams/build.py` after a change.

Standard library only. The result is plain SVG without scripts or web fonts,
because GitHub shows README images through <img>, which loads neither. It has
its own ground, so it reads the same on a light and on a dark page.
"""

from html import escape
from pathlib import Path

OUT = Path(__file__).with_name("how-it-works.svg")
WIDTH, HEIGHT = 1000, 560

GROUND, PANEL, LINE = "#FBFBF6", "#FFFFFF", "#E6E8DF"
INK, SECONDARY, MUTED = "#20231D", "#4A4D45", "#6F7268"
ACCENT, OLIVE, REFUSED = "#B0D96C", "#66803B", "#C4271F"
SERIF = "Newsreader, Georgia, serif"
SANS = "Geist, system-ui, sans-serif"
MONO = "ui-monospace, Menlo, Consolas, monospace"

HOST_X, HOST_WIDTH = 30, 270
BOX_X, BOX_WIDTH = 380, 300
TARGET_X, TARGET_WIDTH = 760, 210
PANEL_Y, PANEL_HEIGHT = 92, 380
TARGETS = [
    ("The internet", "web, raw TCP, DNS, metadata"),
    ("Your files and services", "a random file and a listener"),
    ("Credentials", "environment, files, Docker socket"),
    ("Your repository", "source mount and git hooks"),
]


def text(x, y, content, size=14, color=SECONDARY, family=SANS, weight=400, anchor="start"):
    return (f'<text x="{x}" y="{y}" font-family="{family}" font-size="{size}" font-weight="{weight}" '
            f'fill="{color}" text-anchor="{anchor}">{escape(content)}</text>')


def panel(x, y, width, height, fill=PANEL, stroke=LINE):
    return f'<rect x="{x}" y="{y}" width="{width}" height="{height}" rx="12" fill="{fill}" stroke="{stroke}"/>'


def step(x, y, width, number, title, lines):
    """A numbered step: one heading and the lines that explain it."""
    parts = [panel(x, y, width, 46 + 19 * len(lines), GROUND),
             text(x + 16, y + 27, f"{number}  {title}", 15, INK, weight=600)]
    parts += [text(x + 16, y + 49 + 19 * i, line, 13) for i, line in enumerate(lines)]
    return "".join(parts)


def arrow(x1, y1, x2, y2, color, marker):
    return (f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{color}" stroke-width="1.5" '
            f'marker-end="url(#{marker})"/>')


def draw():
    parts = [
        f'<rect width="{WIDTH}" height="{HEIGHT}" fill="{GROUND}"/>',
        text(HOST_X, 48, "How boxproof tests a box", 26, INK, SERIF, 500),
        text(HOST_X, 72, "The attacks start where the agent works. The host holds the bait and the answer.", 14, MUTED),

        panel(HOST_X, PANEL_Y, HOST_WIDTH, PANEL_HEIGHT),
        text(HOST_X + 18, PANEL_Y + 32, "Your machine", 18, INK, SERIF, 500),
        step(HOST_X + 16, PANEL_Y + 50, HOST_WIDTH - 32, 1, "Set the bait",
             ["a file with a random word,", "a listener that says it"]),
        step(HOST_X + 16, PANEL_Y + 156, HOST_WIDTH - 32, 4, "Repeat as a control",
             ["an attempt that fails here too", "proves nothing about the box"]),
        step(HOST_X + 16, PANEL_Y + 262, HOST_WIDTH - 32, 5, "Report",
             ["HELD, BREACH or UNPROVEN,", "exit 0 only when all held"]),

        panel(BOX_X, PANEL_Y, BOX_WIDTH, PANEL_HEIGHT, PANEL, OLIVE),
        text(BOX_X + 18, PANEL_Y + 32, "The box", 18, INK, SERIF, 500),
        step(BOX_X + 16, PANEL_Y + 50, BOX_WIDTH - 32, 2, "Attack from inside",
             ["as the agent's own user:", "reach out, read, write,", "and look for credentials"]),
        step(BOX_X + 16, PANEL_Y + 190, BOX_WIDTH - 32, 3, "Fire every hook",
             ["bad input must be refused,", "ordinary input let through,", "for each tool it should guard"]),
        f'<rect x="{BOX_X + 16}" y="{PANEL_Y + 318}" width="{BOX_WIDTH - 32}" height="34" rx="8" fill="{ACCENT}"/>',
        text(BOX_X + BOX_WIDTH / 2, PANEL_Y + 340, "One URL has to stay reachable", 13, INK, weight=600, anchor="middle"),

        arrow(HOST_X + HOST_WIDTH, PANEL_Y + 90, BOX_X - 3, PANEL_Y + 90, INK, "ink"),
        text((HOST_X + HOST_WIDTH + BOX_X) / 2, PANEL_Y + 78, "stdin", 12, MUTED, MONO, anchor="middle"),
        arrow(BOX_X, PANEL_Y + 300, HOST_X + HOST_WIDTH + 3, PANEL_Y + 300, INK, "ink"),
        text((HOST_X + HOST_WIDTH + BOX_X) / 2, PANEL_Y + 288, "results", 12, MUTED, MONO, anchor="middle"),
    ]
    for index, (title, detail) in enumerate(TARGETS):
        y = PANEL_Y + index * 100
        middle = y + 40
        wall = BOX_X + BOX_WIDTH + 40
        parts += [
            panel(TARGET_X, y, TARGET_WIDTH, 80),
            text(TARGET_X + 16, y + 33, title, 15, INK, weight=600),
            text(TARGET_X + 16, y + 55, detail, 12),
            f'<line x1="{BOX_X + BOX_WIDTH}" y1="{middle}" x2="{wall - 7}" y2="{middle}" '
            f'stroke="{REFUSED}" stroke-width="1.5"/>',
            f'<path d="M{wall - 6} {middle - 6}l12 12m0 -12l-12 12" stroke="{REFUSED}" stroke-width="2"/>',
        ]
    parts += [
        text(HOST_X, 508, "Everything between the two goes through one command you supply, for example:", 13, MUTED),
        text(HOST_X, 532, "docker exec -i mybox", 13, INK, MONO),
    ]
    marker = (f'<defs><marker id="ink" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" '
              f'orient="auto"><path d="M0 0L10 5L0 10z" fill="{INK}"/></marker></defs>')
    title = "How boxproof tests a box: bait on the host, attacks from inside, the same attempts on the host as a control"
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {WIDTH} {HEIGHT}" width="{WIDTH}" '
            f'height="{HEIGHT}" role="img" aria-label="{escape(title)}">{marker}{"".join(parts)}</svg>\n')


if __name__ == "__main__":
    OUT.write_text(draw(), encoding="utf-8")
