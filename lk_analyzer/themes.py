from __future__ import annotations

from dataclasses import dataclass
from typing import Dict


def rgb888_to_rgb565(r: int, g: int, b: int) -> int:
    return ((r & 0xF8) << 8) | ((g & 0xFC) << 3) | ((b & 0xF8) >> 3)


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


VIVID_THEMES: Dict[str, UIThemePalette] = {
    "neon": UIThemePalette(
        name="neon",
        description="Midnight Navy + Electric Cyan Header + Magenta Accent + Orange/Cyan/Emerald Active Cards",
        bg=rgb888_to_rgb565(9, 16, 38),
        header_bg=rgb888_to_rgb565(0, 184, 255),
        header_fg=rgb888_to_rgb565(8, 14, 32),
        accent_bar=rgb888_to_rgb565(255, 42, 133),
        card_unsel_bg=rgb888_to_rgb565(24, 40, 74),
        card_unsel_border=rgb888_to_rgb565(56, 92, 152),
        card_unsel_fg=rgb888_to_rgb565(232, 244, 255),
        card_sel_border=rgb888_to_rgb565(255, 255, 255),
        card_sel_fg=rgb888_to_rgb565(8, 12, 26),
        card_recovery_bg=rgb888_to_rgb565(255, 140, 0),
        card_fastboot_bg=rgb888_to_rgb565(0, 216, 255),
        card_normal_bg=rgb888_to_rgb565(0, 230, 118),
        footer_bg=rgb888_to_rgb565(16, 29, 61),
        footer_fg=rgb888_to_rgb565(255, 214, 10),
    ),
    "sunset": UIThemePalette(
        name="sunset",
        description="Deep Plum + Hot Coral Header + Gold Accent + Gold/Violet/Mint Active Cards",
        bg=rgb888_to_rgb565(20, 10, 36),
        header_bg=rgb888_to_rgb565(255, 51, 102),
        header_fg=rgb888_to_rgb565(255, 255, 255),
        accent_bar=rgb888_to_rgb565(255, 204, 0),
        card_unsel_bg=rgb888_to_rgb565(42, 24, 68),
        card_unsel_border=rgb888_to_rgb565(110, 64, 158),
        card_unsel_fg=rgb888_to_rgb565(250, 238, 255),
        card_sel_border=rgb888_to_rgb565(255, 255, 255),
        card_sel_fg=rgb888_to_rgb565(16, 8, 28),
        card_recovery_bg=rgb888_to_rgb565(255, 196, 0),
        card_fastboot_bg=rgb888_to_rgb565(180, 92, 255),
        card_normal_bg=rgb888_to_rgb565(0, 235, 168),
        footer_bg=rgb888_to_rgb565(30, 16, 52),
        footer_fg=rgb888_to_rgb565(255, 204, 0),
    ),
    "emerald": UIThemePalette(
        name="emerald",
        description="Deep Forest + Neon Mint Header + Gold Accent + Amber/Aqua/Lime Active Cards",
        bg=rgb888_to_rgb565(7, 26, 20),
        header_bg=rgb888_to_rgb565(0, 224, 150),
        header_fg=rgb888_to_rgb565(6, 22, 16),
        accent_bar=rgb888_to_rgb565(255, 210, 0),
        card_unsel_bg=rgb888_to_rgb565(16, 52, 42),
        card_unsel_border=rgb888_to_rgb565(36, 118, 94),
        card_unsel_fg=rgb888_to_rgb565(228, 255, 244),
        card_sel_border=rgb888_to_rgb565(255, 255, 255),
        card_sel_fg=rgb888_to_rgb565(6, 20, 14),
        card_recovery_bg=rgb888_to_rgb565(255, 152, 0),
        card_fastboot_bg=rgb888_to_rgb565(0, 212, 255),
        card_normal_bg=rgb888_to_rgb565(118, 255, 3),
        footer_bg=rgb888_to_rgb565(12, 38, 30),
        footer_fg=rgb888_to_rgb565(160, 255, 220),
    ),
    "ocean": UIThemePalette(
        name="ocean",
        description="Abyssal Blue + Bright Azure Header + Turquoise Accent + Coral/Aqua/Spring Active Cards",
        bg=rgb888_to_rgb565(6, 22, 46),
        header_bg=rgb888_to_rgb565(30, 144, 255),
        header_fg=rgb888_to_rgb565(255, 255, 255),
        accent_bar=rgb888_to_rgb565(0, 240, 224),
        card_unsel_bg=rgb888_to_rgb565(18, 46, 86),
        card_unsel_border=rgb888_to_rgb565(56, 114, 184),
        card_unsel_fg=rgb888_to_rgb565(232, 246, 255),
        card_sel_border=rgb888_to_rgb565(255, 255, 255),
        card_sel_fg=rgb888_to_rgb565(6, 18, 36),
        card_recovery_bg=rgb888_to_rgb565(255, 112, 67),
        card_fastboot_bg=rgb888_to_rgb565(0, 229, 255),
        card_normal_bg=rgb888_to_rgb565(0, 230, 118),
        footer_bg=rgb888_to_rgb565(10, 32, 64),
        footer_fg=rgb888_to_rgb565(128, 236, 255),
    ),
}



def rgb565_to_argb8888(color565: int) -> int:
    r5 = (color565 >> 11) & 0x1F
    g6 = (color565 >> 5) & 0x3F
    b5 = color565 & 0x1F
    r8 = (r5 << 3) | (r5 >> 2)
    g8 = (g6 << 2) | (g6 >> 4)
    b8 = (b5 << 3) | (b5 >> 2)
    return 0xFF000000 | (r8 << 16) | (g8 << 8) | b8
