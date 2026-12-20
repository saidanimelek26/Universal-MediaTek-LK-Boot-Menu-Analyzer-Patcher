from __future__ import annotations

import struct
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from lk_analyzer import modern_menu as mm
from lk_analyzer.themes import VIVID_THEMES


def make_primitives(pixel: bool = True, scale: int = 2) -> mm.ModernTextMenuPrimitives:
    return mm.ModernTextMenuPrimitives(
        supported=True,
        hook=mm.ModernHookInfo(
            0x4C4295C8,
            "app_mt_boot_init",
            0x4C4297C6,
            b"\xd3\x58\x1b\x68",
            "ldr r3, [r2, r3]; ldr r3, [r3]",
        ),
        boot_select_va=0x4C403554,
        boot_app_init_va=0x4C4295C8,
        storage_loader_va=0x4C42C968,
        video_printf_addr=0x4C42BAA0,
        video_clear_addr=0x4C43E58C,
        video_set_cursor_addr=0x4C43E698,
        backlight_on_addr=0x4C420B78,
        display_set_backlight_addr=0x4C416AF4,
        wdt_restart_addr=0x4C45F460,
        wdt_disable_addr=0x4C45F368,
        wdt_mode_reg=0x10007000,
        mt_disp_update_addr=0x4C400D50,
        pgd_ptr_var=0x4C58C9F8,
        fgx_var=0x4C58C9EC,
        bgx_var=0x4C58C9D0,
        eorx_var=0x4C58CA0C,
        pixel_format="ARGB8888",
        bpp=4,
        cursor_is_pixel_xy=pixel,
        text_font_scale=scale,
        key_detect_addr=0x4C4044B4,
        key_struct_addr=0x4C696630,
        key_up_offset=0x138,
        key_down_offset=0x13C,
        key_power_offset=4,
        delay_ms_addr=0x4C45EEF0,
        g_boot_mode_addr=0x4C57B5A8,
        fastboot_value=0x63,
        recovery_value=2,
        normal_value=0,
    )


class ModernMenuLayoutTests(unittest.TestCase):
    def test_vivid_payload_builds_for_all_scales_and_themes(self) -> None:
        for scale in (1, 2, 3, 4):
            for pixel in (True, False):
                for theme in sorted(VIVID_THEMES):
                    with self.subTest(scale=scale, pixel=pixel, theme=theme):
                        prim = make_primitives(pixel=pixel, scale=scale)
                        code = mm._build_vivid_argb8888_payload(prim, 0x4C40C2BC, VIVID_THEMES[theme])
                        self.assertGreater(len(code), 900)
                        self.assertLess(len(code), 2000)
                        self.assertEqual(code[:2], b"\x2d\xe9")

    def test_vivid_payload_contains_centered_texts(self) -> None:
        prim = make_primitives(pixel=True, scale=2)
        code = mm._build_vivid_argb8888_payload(prim, 0x4C40C2BC, VIVID_THEMES["emerald"])
        for text in (
            b"BOOT MENU | SELECT MODE\x00",
            b"VOL+: Up  |  VOL-: Down  |  PWR: Select\x00",
            b">> [ 1. RECOVERY MODE ] <<\x00",
            b">> [ 2. FASTBOOT MODE ] <<\x00",
            b">> [ 3. NORMAL BOOT ] <<\x00",
            b"[ 1. RECOVERY MODE ]\x00",
            b"[ 2. FASTBOOT MODE ]\x00",
            b"[ 3. NORMAL BOOT ]\x00",
            b"Starting Recovery...\x00",
            b"Starting Fastboot...\x00",
            b"Starting System...\x00",
        ):
            self.assertIn(text, code)
        self.assertNotIn(b"  BOOT MENU | SELECT MODE   \x00", code)
        for s in (
            b"BOOT MENU | SELECT MODE",
            b"VOL+: Up  |  VOL-: Down  |  PWR: Select",
            b">> [ 2. FASTBOOT MODE ] <<",
            b"Starting Fastboot...",
        ):
            self.assertIn(struct.pack("<I", len(s) * 16 // 2), code)

    def test_vivid_payload_modes_table_and_g_boot_mode_literal(self) -> None:
        prim = make_primitives(pixel=True, scale=2)
        code = mm._build_vivid_argb8888_payload(prim, 0x4C40C2BC, VIVID_THEMES["emerald"])
        modes = bytes([2, 0x63, 0, 0]) + b"BOOT MENU | SELECT MODE\x00"
        self.assertIn(modes, code)
        self.assertIn(struct.pack("<I", 0x4C57B5A8), code)


class VolumePromptHelperTests(unittest.TestCase):
    def test_prompt_mode_value(self) -> None:
        self.assertEqual(
            mm._prompt_mode_value("Please Press Volumeup more than 3s to Enter System", 0x63, 2, 0), 0
        )
        self.assertEqual(
            mm._prompt_mode_value("Please Press VolumeDown more than 3s to FastbootMode", 0x63, 2, 0), 0x63
        )
        self.assertEqual(mm._prompt_mode_value("Hold Volume Up for Recovery", 0x63, 2, 0), 2)
        self.assertIsNone(mm._prompt_mode_value("Volume Up", 0x63, 2, 0))
        self.assertIsNone(mm._find_volume_key_directions(None, None, None, None, 0x63, 2, 0))

    def test_key_press_branch_trace(self) -> None:
        I = lambda a, m, o: SimpleNamespace(address=a, mnemonic=m, op_str=o)
        insns = [
            I(0x1000, "ldrh.w", "r0, [r5, #0x138]"),
            I(0x1004, "bl", "#0x900"),
            I(0x1008, "cmp", "r0, #0"),
            I(0x100A, "bne", "#0x1100"),
            I(0x100C, "ldrh.w", "r0, [r5, #0x13c]"),
            I(0x1010, "bl", "#0x900"),
            I(0x1014, "cmp", "r0, #0"),
            I(0x1016, "beq", "#0x1000"),
            I(0x1018, "movw", "r0, #0xbb8"),
            I(0x101C, "bl", "#0x910"),
            I(0x1020, "ldrh.w", "r0, [r5, #0x13c]"),
            I(0x1024, "bl", "#0x900"),
            I(0x1028, "cmp", "r0, #0"),
            I(0x102A, "beq", "#0x1000"),
            I(0x102C, "movs", "r2, #0x63"),
            I(0x102E, "ldr", "r3, [pc, #0x20]"),
            I(0x1030, "str", "r2, [r4]"),
            I(0x1032, "b", "#0x1000"),
            I(0x1100, "movw", "r0, #0xbb8"),
            I(0x1104, "bl", "#0x910"),
            I(0x1108, "ldrh.w", "r0, [r5, #0x138]"),
            I(0x110C, "bl", "#0x900"),
            I(0x1110, "cmp", "r0, #0"),
            I(0x1112, "bne", "#0x1200"),
            I(0x1114, "b", "#0x1000"),
            I(0x1200, "movs", "r2, #0"),
            I(0x1202, "b", "#0x1300"),
            I(0x1300, "str", "r2, [r4]"),
            I(0x1302, "b", "#0x1000"),
        ]
        by_addr = {i.address: i for i in insns}
        records, pressed = mm._collect_key_press_branches(insns, 0x900)
        self.assertEqual(set(records), {0x138, 0x13C})
        dummy_as = SimpleNamespace(read_u32=lambda _addr: None)
        vals_138 = mm._trace_stored_constants([records[0x138][0]], insns, by_addr, dummy_as, pressed)
        vals_13c = mm._trace_stored_constants([records[0x13C][0]], insns, by_addr, dummy_as, pressed)
        self.assertEqual(vals_138, {0})
        self.assertEqual(vals_13c, {0x63})


if __name__ == "__main__":
    unittest.main()
