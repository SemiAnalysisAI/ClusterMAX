from __future__ import annotations

import io
import os
import unittest
from unittest import mock

from cmax import banner
from cmax.banner import ASCII_FONT, BLOCK_FONT, FONTS
from cmax.progress import Theme


class FakeTty(io.StringIO):
    encoding = "utf-8"

    def isatty(self) -> bool:
        return True


class FakePipe(io.StringIO):
    encoding = "utf-8"

    def isatty(self) -> bool:
        return False


def test_banner_renders_to_a_terminal_but_not_a_pipe() -> None:
    stream = FakeTty()
    with mock.patch.dict(os.environ, {"NO_COLOR": "1"}, clear=True):
        assert banner.print_banner(stream)
    assert stream.getvalue().strip()

    pipe = io.StringIO()
    assert not banner.print_banner(pipe)
    assert pipe.getvalue() == ""


def test_banner_is_ascii_safe() -> None:
    class AsciiTty(FakeTty):
        encoding = "ascii"

        def write(self, text: str) -> int:
            text.encode(self.encoding)
            return super().write(text)

    stream = AsciiTty()
    with mock.patch.dict(os.environ, {"NO_COLOR": "1"}, clear=True):
        assert banner.print_banner(stream)
    assert stream.getvalue().strip()


def test_disabled_banner_produces_no_output() -> None:
    stream = FakeTty()
    with mock.patch.dict(os.environ, {"CLUSTERMAX_PROGRESS": "0"}, clear=True):
        assert not banner.print_banner(stream)
    assert stream.getvalue() == ""


class FontShapeTest(unittest.TestCase):
    def test_every_font_covers_the_word(self):
        for font in FONTS:
            self.assertTrue(font.covers(banner.WORD), font.name)

    def test_fonts_are_ordered_widest_first(self):
        widths = [font.measure(banner.WORD) for font in FONTS]
        self.assertEqual(widths, sorted(widths, reverse=True))


class ComposeTest(unittest.TestCase):
    def test_every_row_has_the_declared_width(self):
        for font in FONTS:
            for word in (banner.WORD, *font.glyphs):
                with self.subTest(font=font.name, word=word):
                    rows = font.compose(word)
                    self.assertEqual(len(rows), font.height)
                    self.assertEqual(
                        {len(row) for row in rows},
                        {font.measure(word)},
                    )
                    self.assertLessEqual(set("".join(rows)), {font.ink, " "})

    def test_measure_counts_letters_and_gaps(self):
        self.assertEqual(BLOCK_FONT.measure("CLUSTERMAX"), 10 * 7 + 9 * 1)
        self.assertEqual(ASCII_FONT.measure("CLUSTERMAX"), 10 * 5 + 9 * 2)
        self.assertEqual(BLOCK_FONT.measure("C"), 7)
        self.assertEqual(BLOCK_FONT.measure(""), 0)

    def test_letters_do_not_touch(self):
        # The gap is what keeps the word readable. Every row must show a run of
        # blanks wherever two solid uprights meet.
        for font in FONTS:
            for row in font.compose("MM"):
                self.assertIn(" " * font.gap, row, font.name)

    def test_ascii_font_is_ascii(self):
        # The ASCII font exists so a terminal that cannot encode a block still
        # gets art. A stray non-ASCII glyph would defeat that.
        for row in ASCII_FONT.compose(banner.WORD):
            row.encode("ascii")

    def test_block_font_uses_the_block_character(self):
        joined = "".join(BLOCK_FONT.compose(banner.WORD))
        self.assertIn("█", joined)
        self.assertEqual(set(joined), {"█", " "})

    def test_unknown_letter_is_rejected(self):
        with self.assertRaises(KeyError) as caught:
            BLOCK_FONT.compose("MAX9")
        self.assertIn("9", str(caught.exception))


class SelectFontTest(unittest.TestCase):
    def test_wide_utf_terminal_gets_the_block_font(self):
        self.assertIs(
            banner.select_font(width=120, unicode_ok=True), BLOCK_FONT
        )

    def test_exact_block_width_still_gets_the_block_font(self):
        width = BLOCK_FONT.measure(banner.WORD)
        self.assertIs(
            banner.select_font(width=width, unicode_ok=True), BLOCK_FONT
        )

    def test_one_column_short_steps_down_to_ascii(self):
        width = BLOCK_FONT.measure(banner.WORD) - 1
        self.assertIs(
            banner.select_font(width=width, unicode_ok=True), ASCII_FONT
        )

    def test_non_utf_terminal_skips_the_block_font_at_any_width(self):
        # A block written to a latin1 terminal raises UnicodeEncodeError on the
        # write, which would let the banner end a run.
        self.assertIs(
            banner.select_font(width=500, unicode_ok=False), ASCII_FONT
        )

    def test_terminal_too_narrow_for_any_font_selects_none(self):
        width = ASCII_FONT.measure(banner.WORD) - 1
        self.assertIsNone(banner.select_font(width=width, unicode_ok=True))


class BrandColorTest(unittest.TestCase):
    def test_brand_gold_is_sa_amber(self):
        self.assertEqual(banner.GOLD.hex.upper(), "#E8A830")
        self.assertEqual(
            banner.GOLD.rgb,
            (0xE8, 0xA8, 0x30),
        )

    def test_truecolor_terminal_gets_the_exact_value(self):
        for value in ("truecolor", "24bit", "TrueColor"):
            self.assertEqual(
                banner.GOLD.codes(banner.color_depth({"COLORTERM": value})),
                ("38", "2", "232", "168", "48"),
                value,
            )

    def test_256_color_terminal_gets_the_nearest_palette_entry(self):
        self.assertEqual(
            banner.GOLD.codes(banner.color_depth({"TERM": "xterm-256color"})),
            ("38", "5", str(banner.GOLD.xterm256)),
        )

    def test_plain_terminal_falls_back_to_bold_yellow(self):
        # A 24-bit sequence sent to a terminal that cannot read it prints its
        # digits as text across the banner.
        for env in ({"TERM": "xterm"}, {"TERM": "dumb"}, {}):
            self.assertEqual(banner.GOLD.codes(banner.color_depth(env)), ("33", "1"))

    def test_truecolor_wins_over_a_256_color_term(self):
        codes = banner.GOLD.codes(
            banner.color_depth({"COLORTERM": "truecolor", "TERM": "xterm-256color"})
        )
        self.assertEqual(codes, ("38", "2", "232", "168", "48"))

    def test_nearest_palette_entry_is_the_closest_one(self):
        # Recompute the claim rather than trusting the constant, so a future
        # edit to BRAND_RGB cannot leave a stale index behind.
        levels = (0, 95, 135, 175, 215, 255)
        target = banner.GOLD.rgb

        def entry(index: int) -> tuple[int, int, int]:
            offset = index - 16
            return (
                levels[offset // 36],
                levels[(offset // 6) % 6],
                levels[offset % 6],
            )

        distances = {
            index: sum((a - b) ** 2 for a, b in zip(entry(index), target))
            for index in range(16, 232)
        }
        self.assertEqual(min(distances, key=distances.get), banner.GOLD.xterm256)

    def test_render_uses_the_brand_color_by_default(self):
        with mock.patch.dict("os.environ", {"COLORTERM": "truecolor"}):
            lines = banner.render(width=120, theme=Theme(color=True))
        self.assertIn("\x1b[38;2;232;168;48m", lines[0])


class LogoCompositionTest(unittest.TestCase):
    """How the banner composes the mark from `cmax/logo.py`."""
    def test_grid_is_the_same_height_as_the_block_font(self):
        # The mark is drawn beside the block wordmark, so a height mismatch
        # would leave rows that cannot be joined.
        self.assertEqual(banner.LOGO_HEIGHT, BLOCK_FONT.height)

    def test_full_width_is_the_mark_the_gap_and_the_wordmark(self):
        self.assertEqual(
            banner.full_width(),
            banner.LOGO_WIDTH + banner.LOGO_GAP + BLOCK_FONT.measure(banner.WORD),
        )

    def test_wide_terminal_draws_the_mark_with_both_colors(self):
        lines = banner.render(
            width=banner.full_width(),
            theme=Theme(color=True, unicode=True),
            depth=banner.TRUECOLOR,
        )
        joined = "\n".join(lines)
        self.assertIn("\x1b[38;2;11;134;209m", joined)
        self.assertIn("\x1b[38;2;247;176;65m", joined)
        self.assertIn("\x1b[38;2;232;168;48m", joined)

    def test_one_column_short_of_full_width_drops_the_mark(self):
        lines = banner.render(
            width=banner.full_width() - 1,
            theme=Theme(color=True, unicode=True),
            depth=banner.TRUECOLOR,
        )
        joined = "\n".join(lines)
        self.assertNotIn("\x1b[38;2;11;134;209m", joined)
        self.assertIn("\x1b[38;2;232;168;48m", joined)

    def test_non_utf_terminal_never_draws_the_mark(self):
        # The mark is drawn with blocks, so it cannot go to a latin1 terminal.
        lines = banner.render(
            width=500, theme=Theme(color=True, unicode=False)
        )
        for line in lines:
            line.encode("ascii")


class RenderTest(unittest.TestCase):
    def test_whole_banner_is_centered_when_the_mark_is_drawn(self):
        # With the mark present the block being centred is the mark, the gap,
        # and the wordmark together, so the wordmark alone sits off centre.
        width = 120
        lines = banner.render(
            width=width, theme=Theme(color=False, unicode=True)
        )
        margin = (width - banner.full_width()) // 2
        # Row 5 of the mark starts at column 0, so its line shows the margin
        # with nothing in front of it.
        self.assertTrue(lines[5].startswith(" " * margin + "█"))

    def test_wordmark_is_centered_when_the_mark_is_dropped(self):
        width = BLOCK_FONT.measure(banner.WORD) + 10
        lines = banner.render(
            width=width, theme=Theme(color=False, unicode=True)
        )
        margin = (width - BLOCK_FONT.measure(banner.WORD)) // 2
        first = lines[0]
        self.assertTrue(first.startswith(" " * margin))
        self.assertFalse(first.startswith(" " * (margin + 1)))

    def test_no_line_carries_trailing_whitespace(self):
        for width in (120, 79, 70):
            for line in banner.render(width=width, theme=Theme(color=False)):
                self.assertEqual(line, line.rstrip())

    def test_narrow_terminal_falls_back_to_the_plain_word(self):
        lines = banner.render(
            width=ASCII_FONT.measure(banner.WORD) - 1, theme=Theme(color=False)
        )
        self.assertEqual(lines, ["CLUSTERMAX"])

    def test_non_utf_theme_renders_the_ascii_font(self):
        lines = banner.render(
            width=120, theme=Theme(color=False, unicode=False)
        )
        self.assertEqual(len(lines), ASCII_FONT.height)
        for line in lines:
            line.encode("ascii")

    def test_utf_theme_renders_the_block_font(self):
        lines = banner.render(width=120, theme=Theme(color=False, unicode=True))
        self.assertEqual(len(lines), BLOCK_FONT.height)
        self.assertIn("█", lines[0])

    def test_color_theme_wraps_each_row_and_plain_theme_does_not(self):
        colored = banner.render(width=120, theme=Theme(color=True))
        plain = banner.render(width=120, theme=Theme(color=False))
        self.assertTrue(all("\x1b[" in line for line in colored))
        self.assertTrue(all("\x1b[" not in line for line in plain))

    def test_empty_word_renders_nothing(self):
        self.assertEqual(banner.render(width=120, word=""), [])


class ShouldShowTest(unittest.TestCase):
    def test_terminal_is_shown(self):
        with mock.patch.dict("os.environ", {}, clear=True):
            self.assertTrue(banner.should_show(FakeTty()))

    def test_pipe_is_not_shown(self):
        with mock.patch.dict("os.environ", {}, clear=True):
            self.assertFalse(banner.should_show(FakePipe()))

    def test_progress_off_switch_also_turns_the_banner_off(self):
        # The banner is decoration on the same terminal the progress display
        # claims, so the one escape hatch must cover both.
        for value in ("0", "no", "off", "false"):
            with mock.patch.dict("os.environ", {"CLUSTERMAX_PROGRESS": value}):
                self.assertFalse(banner.should_show(FakeTty()))


class PrintBannerTest(unittest.TestCase):
    def test_latin1_terminal_receives_encodable_art(self):
        class Latin1Tty(FakeTty):
            encoding = "latin-1"

        stream = Latin1Tty()
        with mock.patch.dict("os.environ", {"NO_COLOR": "1"}):
            with mock.patch(
                "shutil.get_terminal_size", return_value=os.terminal_size((120, 30))
            ):
                banner.print_banner(stream)
        stream.getvalue().encode("latin-1")

    def test_pipe_receives_nothing(self):
        stream = FakePipe()
        self.assertFalse(banner.print_banner(stream))
        self.assertEqual(stream.getvalue(), "")
