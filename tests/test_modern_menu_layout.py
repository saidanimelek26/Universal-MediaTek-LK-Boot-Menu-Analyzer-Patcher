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
from lk_analyzer.arch import DisassemblerBackend
from lk_analyzer.config_manager import _set_extra_patch_config, format_kconfig
from lk_analyzer.models import Architecture, InstructionSet
from lk_analyzer.themes import DEFAULT_THEME, VIVID_THEMES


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
    def test_only_sunset_arcade_theme_is_available(self) -> None:
        self.assertEqual(DEFAULT_THEME, "sunset")
        self.assertEqual(sorted(VIVID_THEMES), ["sunset"])
        self.assertIn("Sunset Arcade", VIVID_THEMES["sunset"].description)

    def test_vivid_payload_builds_for_all_scales(self) -> None:
        for scale in (1, 2, 3, 4):
            for pixel in (True, False):
                for row_col in ((False,) if pixel else (False, True)):
                    with self.subTest(scale=scale, pixel=pixel, row_col=row_col):
                        prim = make_primitives(pixel=pixel, scale=scale)
                        prim.cursor_is_row_col = row_col
                        code = mm._build_vivid_argb8888_payload(prim, 0x4C40C2BC, VIVID_THEMES[DEFAULT_THEME])
                        self.assertGreater(len(code), 2000)
                        self.assertLess(len(code), 6000)
                        self.assertEqual(code[:2], b"\x2d\xe9")
        self.assertEqual(mm.MENU_AUTO_BOOT_SECONDS, 7)

    def test_sunset_arcade_texts_and_removed_footer(self) -> None:
        prim = make_primitives(pixel=True, scale=2)
        code = mm._build_vivid_argb8888_payload(prim, 0x4C40C2BC, VIVID_THEMES[DEFAULT_THEME])
        for text in (
            b"DEVELOPED BY MELEK SAIDANI\x00",
            b"B  O  O  T    M  E  N  U\x00",
            b"CHOOSE YOUR BOOT PATH\x00",
            b" MANUAL SELECT \x00",
            b"SELECTED\x00",
            b">>\x00",
            b"RECOVERY\x00",
            b"FASTBOOT\x00",
            b"NORMAL BOOT\x00",
            b"BOOT TO RECOVERY\x00",
            b"USB FLASH AND SERVICE MODE\x00",
            b"START ANDROID SYSTEM\x00",
            b"Starting Recovery...\x00",
            b"Starting Fastboot...\x00",
            b"Starting System...\x00",
        ):
            self.assertIn(text, code)
        for sec in range(1, mm.MENU_AUTO_BOOT_SECONDS + 1):
            self.assertIn(f"AUTO BOOT IN {sec}s\x00".encode(), code)
        for removed in (
            b"BOOT MENU | SELECT MODE",
            b"VOL+",
            b"VOL-",
            b"PWR: Select",
            b"MEDIATEK LITTLE KERNEL",
            b"RECOVERY MODE",
            b"FASTBOOT MODE",
            b"1. RECOVERY",
        ):
            self.assertNotIn(removed, code)
        dis = DisassemblerBackend(Architecture.ARM32)
        insns = list(dis.disasm_range(code, 0x4C40C2BC, InstructionSet.THUMB, detail=False))
        mnemonics = {f"{i.mnemonic} {i.op_str}" for i in insns}
        for s in (b"DEVELOPED BY MELEK SAIDANI", b"B  O  O  T    M  E  N  U", b"CHOOSE YOUR BOOT PATH"):
            half = len(s) * 16 // 2
            self.assertTrue(
                f"movs r1, #{hex(half)}" in mnemonics or f"movw r1, #{hex(half)}" in mnemonics,
                f"missing centered constant for {s!r}",
            )
        self.assertIn(struct.pack("<I", len(b"Starting Fastboot...") * 16 // 2), code)

    def test_vivid_payload_modes_timer_and_addresses(self) -> None:
        prim = make_primitives(pixel=True, scale=2)
        code = mm._build_vivid_argb8888_payload(prim, 0x4C40C2BC, VIVID_THEMES[DEFAULT_THEME])
        self.assertIn(bytes([2, 0x63, 0, 0]) + bytes((124, 200, 237, 254)), code)
        dis = DisassemblerBackend(Architecture.ARM32)
        insns = list(dis.disasm_range(code, 0x4C40C2BC, InstructionSet.THUMB, detail=False))
        mnemonics = {f"{i.mnemonic} {i.op_str}" for i in insns}
        self.assertIn("movw r2, #0xb5a8", mnemonics)
        self.assertIn("movt r2, #0x4c57", mnemonics)
        bl_targets = {i.op_str for i in insns if i.mnemonic == "bl"}
        self.assertIn("#0x4c45f460", bl_targets)
        self.assertIn("#0x4c42baa0", bl_targets)
        self.assertIn("#0x4c43e698", bl_targets)
        self.assertIn("#0x4c4044b4", bl_targets)
        self.assertIn("#0x4c45eef0", bl_targets)

    def test_vivid_payload_uses_short_descriptions_on_large_scale(self) -> None:
        prim = make_primitives(pixel=True, scale=4)
        code = mm._build_vivid_argb8888_payload(prim, 0x4C40C2BC, VIVID_THEMES[DEFAULT_THEME])
        self.assertIn(b"USB FLASH SERVICE\x00", code)
        self.assertIn(b"ANDROID SYSTEM\x00", code)
        self.assertNotIn(b"USB FLASH AND SERVICE MODE\x00", code)

    def test_split_payload_for_cell_cursor_console(self) -> None:
        prim = make_primitives(pixel=False, scale=1)
        prim.cursor_is_row_col = True
        code, data = mm._build_vivid_argb8888_payload(
            prim,
            0x4800DF68,
            VIVID_THEMES[DEFAULT_THEME],
            data_va=0x4802D688,
            split_parts=True,
        )
        self.assertLessEqual(len(code), 2340)
        self.assertEqual(len(data), 672)
        self.assertEqual(data[:4], bytes.fromhex("330619ff"))
        dis = DisassemblerBackend(Architecture.ARM32)
        insns = list(dis.disasm_range(code, 0x4800DF68, InstructionSet.THUMB, detail=False))
        mnemonics = {f"{i.mnemonic} {i.op_str}" for i in insns}
        self.assertIn("movw r0, #0xd688", mnemonics)
        self.assertIn("movt r0, #0x4802", mnemonics)
        self.assertFalse(any(i.mnemonic.startswith("udiv") for i in insns))
        self.assertIn("ldrh.w r0, [r4, #0x138]", mnemonics)
        self.assertIn("ldrh.w r0, [r4, #0x13c]", mnemonics)

    def test_second_extra_patch_config_keys(self) -> None:
        cfg: dict = {}
        _set_extra_patch_config(
            cfg,
            [
                {
                    "address": 0x4800DF64,
                    "file_offset": 0xE164,
                    "size": 10,
                    "original_sha256": "a" * 64,
                    "replacement_bytes_hex": "00",
                    "replacement_sha256": "b" * 64,
                },
                {
                    "address": 0x4802D688,
                    "file_offset": 0x2D888,
                    "size": 20,
                    "original_sha256": "c" * 64,
                    "replacement_bytes_hex": "11",
                    "replacement_sha256": "d" * 64,
                },
            ],
        )
        text = format_kconfig(cfg)
        self.assertIn("CONFIG_PATCH_EXTRA_ADDR=0x4800df64", text)
        self.assertIn("CONFIG_PATCH_EXTRA2_ADDR=0x4802d688", text)
        self.assertIn("CONFIG_PATCH_EXTRA2_SIZE=20", text)
        self.assertIn("CONFIG_PATCH_EXTRA2_FILE_OFFSET=0x2d888", text)
        _set_extra_patch_config(cfg, [])
        self.assertNotIn("CONFIG_PATCH_EXTRA_ADDR", cfg)
        self.assertNotIn("CONFIG_PATCH_EXTRA2_ADDR", cfg)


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
