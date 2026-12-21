from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Tuple


DEFAULT_THEME = "sunset"


def rgb888_to_rgb565(r: int, g: int, b: int) -> int:
    return ((r & 0xF8) << 8) | ((g & 0xFC) << 3) | ((b & 0xF8) >> 3)


def rgb24_to_argb8888(rgb: int) -> int:
    return 0xFF000000 | (rgb & 0xFFFFFF)


def rgb565_to_argb8888(color565: int) -> int:
    r5 = (color565 >> 11) & 0x1F
    g6 = (color565 >> 5) & 0x3F
    b5 = color565 & 0x1F
    r8 = (r5 << 3) | (r5 >> 2)
    g8 = (g6 << 2) | (g6 >> 4)
    b8 = (b5 << 3) | (b5 >> 2)
    return 0xFF000000 | (r8 << 16) | (g8 << 8) | b8


@dataclass(frozen=True)
class UIThemePalette:
    name: str
    description: str
    bg: int
    header_bg: int
    header_fg: int
    accent_bar: int
    card_unsel_bg: int
    card_unsel_border: int
    card_unsel_fg: int
    card_sel_border: int
    card_sel_fg: int
    card_recovery_bg: int
    card_fastboot_bg: int
    card_normal_bg: int
    footer_bg: int
    footer_fg: int


@dataclass(frozen=True)
class SunsetArcadePalette:
    bg_top: int
    bg_bands: Tuple[int, ...]
    topbar: Tuple[int, ...]
    star_colors: Tuple[int, ...]
    sun_colors: Tuple[int, ...]
    title_fg: int
    title_shadow: int
    credit_fg: int
    sub_fg: int
    stripe_colors: Tuple[int, ...]
    timer_border: int
    timer_bg: int
    timer_fg: int
    card_border_unsel: int
    card_bg_unsel: int
    card_label_unsel: int
    card_accent: Tuple[int, ...]
    num_bg_unsel: Tuple[Tuple[int, int, int], ...]
    num_fg_unsel: int
    card_sel_border: int
    card_sel_bg: int
    card_sel_fg: int
    card_sel_num_bg: int
    card_sel_num_fg: int
    pill_border: int
    pill_bg: int
    pill_fg: int
    confirm_bg: int
    confirm_fg: Tuple[int, ...]
    white: int
    black: int


VIVID_THEMES: Dict[str, UIThemePalette] = {
    "sunset": UIThemePalette(
        name="sunset",
        description="Sunset Arcade - Deep Plum + Magenta Glow + Striped Sun + Cyan Selected Card",
        bg=rgb888_to_rgb565(26, 6, 47),
        header_bg=rgb888_to_rgb565(255, 46, 147),
        header_fg=rgb888_to_rgb565(255, 255, 255),
        accent_bar=rgb888_to_rgb565(255, 225, 77),
        card_unsel_bg=rgb888_to_rgb565(28, 7, 54),
        card_unsel_border=rgb888_to_rgb565(75, 36, 112),
        card_unsel_fg=rgb888_to_rgb565(255, 247, 255),
        card_sel_border=rgb888_to_rgb565(255, 255, 255),
        card_sel_fg=rgb888_to_rgb565(6, 16, 51),
        card_recovery_bg=rgb888_to_rgb565(255, 159, 28),
        card_fastboot_bg=rgb888_to_rgb565(0, 198, 255),
        card_normal_bg=rgb888_to_rgb565(43, 255, 176),
        footer_bg=rgb888_to_rgb565(28, 7, 54),
        footer_fg=rgb888_to_rgb565(255, 225, 77),
    ),
}


SUNSET_ARCADE = SunsetArcadePalette(
    bg_top=rgb24_to_argb8888(0x190633),
    bg_bands=tuple(
        rgb24_to_argb8888(c)
        for c in (0x190633, 0x2C0A52, 0x470B63, 0x5A0D68, 0x7B106D, 0xA5166B, 0x6A0D5E, 0x1A062F)
    ),
    topbar=tuple(rgb24_to_argb8888(c) for c in (0xFFE14D, 0xFF9F1C, 0xFF4E50, 0xFF2E93)),
    star_colors=tuple(rgb24_to_argb8888(c) for c in (0xFFE14D, 0x7DF3FF, 0xFF8AD8, 0xFFFFFF)),
    sun_colors=tuple(
        rgb24_to_argb8888(c)
        for c in (0xFFE14D, 0xFFC61A, 0xFF9F1C, 0xFF6B2C, 0xFF4E50, 0xFF2E93, 0xE01E8C, 0xB8168F)
    ),
    title_fg=rgb24_to_argb8888(0xFFE14D),
    title_shadow=rgb24_to_argb8888(0xFF2E93),
    credit_fg=rgb24_to_argb8888(0x7DF3FF),
    sub_fg=rgb24_to_argb8888(0xFFFFFF),
    stripe_colors=tuple(rgb24_to_argb8888(c) for c in (0xFFE14D, 0xFF9F1C, 0xFF2E93)),
    timer_border=rgb24_to_argb8888(0xFF9F1C),
    timer_bg=rgb24_to_argb8888(0x1C0736),
    timer_fg=rgb24_to_argb8888(0x7DF3FF),
    card_border_unsel=rgb24_to_argb8888(0x4B2470),
    card_bg_unsel=rgb24_to_argb8888(0x1C0736),
    card_label_unsel=rgb24_to_argb8888(0xFFFFFF),
    card_accent=tuple(rgb24_to_argb8888(c) for c in (0xFFD23F, 0x7DF3FF, 0x9DFFD0)),
    num_bg_unsel=(
        tuple(rgb24_to_argb8888(c) for c in (0xFFE14D, 0xFF9F1C, 0xFF4E50)),
        tuple(rgb24_to_argb8888(c) for c in (0x7DF3FF, 0x00C6FF, 0x2979FF)),
        tuple(rgb24_to_argb8888(c) for c in (0xD6FF6B, 0x2BFFB0, 0x00D6B0)),
    ),
    num_fg_unsel=rgb24_to_argb8888(0x12052A),
    card_sel_border=rgb24_to_argb8888(0xFFFFFF),
    card_sel_bg=rgb24_to_argb8888(0x24C8F5),
    card_sel_fg=rgb24_to_argb8888(0x061033),
    card_sel_num_bg=rgb24_to_argb8888(0x061033),
    card_sel_num_fg=rgb24_to_argb8888(0x7DF3FF),
    pill_border=rgb24_to_argb8888(0x7DF3FF),
    pill_bg=rgb24_to_argb8888(0x061033),
    pill_fg=rgb24_to_argb8888(0x7DF3FF),
    confirm_bg=rgb24_to_argb8888(0x190633),
    confirm_fg=tuple(rgb24_to_argb8888(c) for c in (0xFFD23F, 0x7DF3FF, 0xB6FF3B)),
    white=rgb24_to_argb8888(0xFFFFFF),
    black=0xFF000000,
)
