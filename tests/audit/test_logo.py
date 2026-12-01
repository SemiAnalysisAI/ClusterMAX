"""Tests for the SemiAnalysis mark component."""

from __future__ import annotations

import itertools
import unittest
from unittest import mock

from cmax import logo
from cmax.progress import Theme


class GridShapeTest(unittest.TestCase):
    def test_every_row_has_the_declared_width(self):
        self.assertEqual(len(logo.ROWS), logo.HEIGHT)
        self.assertEqual({len(row) for row in logo.ROWS}, {logo.WIDTH})
        self.assertEqual(logo.defects(), [])


class GeometryTest(unittest.TestCase):
    """The measured facts of the mark, pinned against the grid.

    Every rule here was measured from the opaque pixels of the SemiAnalysis
    logo, so a grid edit that drifts from the logo fails here.
    """

    def test_bars_run_at_forty_five_degrees(self):
        # A terminal cell is about twice as tall as wide, so each row must
        # shift the pattern by exactly two columns.
        firsts = [len(row) - len(row.lstrip(".")) for row in logo.ROWS]
        steps = {a - b for a, b in zip(firsts, firsts[1:])}
        self.assertEqual(steps, {2})

    def test_colors_swap_between_the_upper_and_lower_pair(self):
        # In the logo the upper pair is blue then orange and the lower pair
        # holds the same diagonals with the colors exchanged.
        def order(row: str) -> list[str]:
            return [c for c, _ in itertools.groupby(row) if c != "."]

        half = logo.HEIGHT // 2
        upper = [order(row) for row in logo.ROWS[:half]]
        lower = [order(row) for row in logo.ROWS[half:]]
        self.assertTrue(all(pair == ["B", "O"] for pair in upper), upper)
        self.assertTrue(all(pair == ["O", "B"] for pair in lower), lower)

    def test_both_ribbons_are_four_columns_wide(self):
        for row in logo.ROWS:
            runs = [
                len(list(group))
                for char, group in itertools.groupby(row)
                if char != "."
            ]
            self.assertEqual(runs, [4, 4], row)

    def test_consecutive_rows_overlap_so_the_ribbons_read_as_solid(self):
        # A ribbon exactly as wide as the two-column step touches the next row
        # only at a corner, and a terminal that spaces its cells draws that as
        # a chain of separate squares. This is the regression the first mark
        # shipped with.
        def ink_columns(row: str) -> set[int]:
            return {i for i, ch in enumerate(row) if ch != "."}

        for above, below in zip(logo.ROWS, logo.ROWS[1:]):
            shared = ink_columns(above) & ink_columns(below)
            self.assertGreaterEqual(len(shared), 2, (above, below))

    def test_colors_match_the_logo_pixels(self):
        # Sampled from the SemiAnalysis logo PNG.
        self.assertEqual(logo.BLUE.hex.upper(), "#0B86D1")
        self.assertEqual(logo.BLUE.rgb, (0x0B, 0x86, 0xD1))
        self.assertEqual(logo.ORANGE.hex.upper(), "#F7B041")
        self.assertEqual(logo.ORANGE.rgb, (0xF7, 0xB0, 0x41))


class InkTest(unittest.TestCase):
    def test_truecolor_depth_gets_the_exact_value(self):
        self.assertEqual(
            logo.BLUE.codes(logo.TRUECOLOR), ("38", "2", "11", "134", "209")
        )
        self.assertEqual(
            logo.ORANGE.codes(logo.TRUECOLOR), ("38", "2", "247", "176", "65")
        )

    def test_256_depth_gets_the_palette_entry(self):
        self.assertEqual(logo.BLUE.codes(logo.PALETTE256), ("38", "5", "32"))
        self.assertEqual(logo.ORANGE.codes(logo.PALETTE256), ("38", "5", "215"))

    def test_basic_depth_gets_the_16_color_stand_in(self):
        self.assertEqual(logo.BLUE.codes(logo.BASIC), ("34", "1"))
        self.assertEqual(logo.ORANGE.codes(logo.BASIC), ("33", "1"))

    def test_palette_entries_are_the_nearest_by_red_mean(self):
        # Recompute the claim rather than trusting the constants, so an edit
        # to an rgb value cannot leave a stale index behind.
        import math

        levels = (0, 95, 135, 175, 215, 255)

        def entry(index: int) -> tuple[int, int, int]:
            offset = index - 16
            return (
                levels[offset // 36],
                levels[(offset // 6) % 6],
                levels[offset % 6],
            )

        def red_mean(one, two):
            mean_red = (one[0] + two[0]) / 2
            dr, dg, db = (a - b for a, b in zip(one, two))
            return math.sqrt(
                (2 + mean_red / 256) * dr * dr
                + 4 * dg * dg
                + (2 + (255 - mean_red) / 256) * db * db
            )

        for ink in (logo.BLUE, logo.ORANGE):
            nearest = min(
                range(16, 232), key=lambda n: red_mean(entry(n), ink.rgb)
            )
            self.assertEqual(nearest, ink.xterm256, ink.name)


class ColorDepthTest(unittest.TestCase):
    def test_truecolor_is_detected_from_colorterm(self):
        for value in ("truecolor", "24bit", "TrueColor"):
            self.assertEqual(
                logo.color_depth({"COLORTERM": value}), logo.TRUECOLOR, value
            )

    def test_256_palette_is_detected_from_term(self):
        self.assertEqual(
            logo.color_depth({"TERM": "xterm-256color"}), logo.PALETTE256
        )

    def test_everything_else_is_basic(self):
        for env in ({"TERM": "xterm"}, {"TERM": "dumb"}, {}):
            self.assertEqual(logo.color_depth(env), logo.BASIC)

    def test_truecolor_wins_over_a_256_color_term(self):
        depth = logo.color_depth(
            {"COLORTERM": "truecolor", "TERM": "xterm-256color"}
        )
        self.assertEqual(depth, logo.TRUECOLOR)


class PaintTest(unittest.TestCase):
    def test_rows_are_painted_per_run_not_per_cell(self):
        # A sequence for every cell would multiply the line length for no
        # visible difference.
        row = logo.paint_row(logo.ROWS[-1], Theme(color=True), logo.TRUECOLOR)
        self.assertEqual(row.count("\x1b[38;2;"), 2)

    def test_painted_row_keeps_its_printable_width(self):
        import re

        for depth in (logo.TRUECOLOR, logo.PALETTE256, logo.BASIC):
            for row in logo.ROWS:
                painted = logo.paint_row(row, Theme(color=True), depth)
                plain = re.sub(r"\x1b\[[0-9;]*m", "", painted)
                self.assertEqual(len(plain), logo.WIDTH, (depth, row))

    def test_colorless_theme_paints_no_escapes(self):
        for row in logo.ROWS:
            painted = logo.paint_row(row, Theme(color=False), logo.TRUECOLOR)
            self.assertNotIn("\x1b", painted)

    def test_render_returns_the_full_grid(self):
        lines = logo.render(theme=Theme(color=True), depth=logo.TRUECOLOR)
        self.assertEqual(len(lines), logo.HEIGHT)
        joined = "\n".join(lines)
        self.assertIn("\x1b[38;2;11;134;209m", joined)
        self.assertIn("\x1b[38;2;247;176;65m", joined)

    def test_render_reads_the_environment_when_no_depth_is_given(self):
        with mock.patch.dict(
            "os.environ", {"COLORTERM": "truecolor"}
        ):
            lines = logo.render(theme=Theme(color=True))
        self.assertIn("\x1b[38;2;", lines[0])


if __name__ == "__main__":
    unittest.main()
