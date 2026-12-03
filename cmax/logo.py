"""Terminal grid and color model for the SemiAnalysis mark."""

from __future__ import annotations

import itertools
import os
from dataclasses import dataclass

from cmax.progress import Theme

BLOCK = "█"

TRUECOLOR = "truecolor"
PALETTE256 = "256"
BASIC = "basic"

_TRUECOLOR_VALUES = frozenset({"truecolor", "24bit"})


@dataclass(frozen=True)
class Ink:
    """One color across truecolor, 256-color, and 16-color terminals."""

    name: str
    hex: str
    rgb: tuple[int, int, int]
    xterm256: int
    basic: tuple[str, ...]

    def codes(self, depth: str) -> tuple[str, ...]:
        if depth == TRUECOLOR:
            red, green, blue = self.rgb
            return ("38", "2", str(red), str(green), str(blue))
        if depth == PALETTE256:
            return ("38", "5", str(self.xterm256))
        return self.basic


def color_depth(env: dict[str, str] | None = None) -> str:
    """Return the terminal's advertised color depth (truecolor, 256, or basic)."""
    source = os.environ if env is None else env
    if (source.get("COLORTERM") or "").strip().lower() in _TRUECOLOR_VALUES:
        return TRUECOLOR
    if "256color" in (source.get("TERM") or "").lower():
        return PALETTE256
    return BASIC


# The two mark colors, sampled from the logo pixels named in the module
# docstring.
BLUE = Ink(
    name="logo blue",
    hex="#0B86D1",
    rgb=(11, 134, 209),
    xterm256=32,
    basic=("34", "1"),
)
ORANGE = Ink(
    name="logo orange",
    hex="#F7B041",
    rgb=(247, 176, 65),
    xterm256=215,
    basic=("33", "1"),
)

ROWS: tuple[str, ...] = (
    "..........BBBB...OOOO",
    "........BBBB...OOOO..",
    "......BBBB...OOOO....",
    "....OOOO...BBBB......",
    "..OOOO...BBBB........",
    "OOOO...BBBB..........",
)

WIDTH = 21
HEIGHT = 6

_INKS = {"B": BLUE, "O": ORANGE}


def paint_row(row: str, theme: Theme, depth: str) -> str:
    """One mark row, with each run of a color painted as a single sequence.

    Painting per run rather than per cell keeps the line short. A sequence for
    every cell would multiply the row length many times over for no visible
    difference.
    """
    parts: list[str] = []
    for char, group in itertools.groupby(row):
        run = len(list(group))
        if char == ".":
            parts.append(" " * run)
            continue
        parts.append(theme.paint(BLOCK * run, *_INKS[char].codes(depth)))
    return "".join(parts)


def render(*, theme: Theme | None = None, depth: str | None = None) -> list[str]:
    """The mark as `HEIGHT` painted lines with no indent.

    Trailing spaces are kept, so every line is exactly `WIDTH` printable
    columns and a caller can place art directly to the right of any row. A
    caller that ends a line at the mark strips the trail itself.
    """
    resolved = theme or Theme()
    shade = depth if depth is not None else color_depth()
    return [paint_row(row, resolved, shade) for row in ROWS]
