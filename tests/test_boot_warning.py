from __future__ import annotations

import contextlib
import io
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from lk_analyzer.boot_warning import (
    ORANGE_WARNING_REPLACEMENT,
    config_bool,
    discover_orange_state_warning_patch,
    orange_warning_config_from_patch,
)
from lk_analyzer.cli import main
from lk_analyzer.models import InstructionSet


def _fake_session(functions):
    def read_bytes(addr, size):
        return b"\xf8\xb5\x00\x21" + b"\x00" * max(0, size - 4)

    return SimpleNamespace(
        report=SimpleNamespace(functions=functions),
        addr_space=SimpleNamespace(
            read_bytes=read_bytes,
            va_to_file_offset=lambda addr: addr - 0x48200000 + 0x200,
        ),
        disassembler=SimpleNamespace(
            disasm_range=lambda code, addr, isa, detail=False, count=0: [
                SimpleNamespace(size=2, mnemonic="push", op_str="{r3, lr}")
            ]
        ),
    )


def _fn(name, refs, callers):
    return SimpleNamespace(
        name=name,
        isa=InstructionSet.THUMB,
        size=120,
        string_refs=refs,
        callers=callers,
    )


class BootWarningTests(unittest.TestCase):
    def test_config_bool_defaults_to_disabled(self) -> None:
        self.assertFalse(config_bool(None))
        self.assertFalse(config_bool(False))
        self.assertFalse(config_bool("n"))
        self.assertFalse(config_bool("unset"))
        self.assertTrue(config_bool(True))
        self.assertTrue(config_bool("y"))
        self.assertTrue(config_bool("yes"))

    def test_cli_help_exposes_explicit_opt_in(self) -> None:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as caught:
            main(["--help"])
        self.assertEqual(caught.exception.code, 0)
        self.assertIn("--disable-orange-warning", out.getvalue())

    def test_discovers_samsung_orange_warning_function(self) -> None:
        session = _fake_session(
            {
                0x48266538: _fn(
                    "sub_48266538",
                    ["SAMSUNG %s, %s, %s", "orange_state_warning", "%s : %d"],
                    [0x482666A8],
                )
            }
        )
        patch, error = discover_orange_state_warning_patch(session)
        self.assertIsNone(error)
        self.assertIsNotNone(patch)
        self.assertEqual(patch.address, 0x48266538)
        self.assertEqual(patch.file_offset, 0x48266538 - 0x48200000 + 0x200)
        self.assertEqual(patch.original_bytes, b"\xf8\xb5\x00\x21")
        self.assertEqual(patch.replacement_bytes, ORANGE_WARNING_REPLACEMENT)
        cfg = orange_warning_config_from_patch(patch)
        self.assertEqual(cfg["CONFIG_PATCH_ORANGE_WARNING_ADDR"], 0x48266538)
        self.assertEqual(cfg["CONFIG_PATCH_ORANGE_WARNING_SIZE"], 4)

    def test_discovers_generic_orange_warning_strings(self) -> None:
        session = _fake_session(
            {
                0x4C447EEC: _fn(
                    "sub_4C447EEC",
                    [
                        "Orange State",
                        "Your device has been unlocked and can't be trusted",
                        "Your device will boot in 5 seconds",
                    ],
                    [0x4C44800C],
                )
            }
        )
        patch, error = discover_orange_state_warning_patch(session)
        self.assertIsNone(error)
        self.assertIsNotNone(patch)
        self.assertEqual(patch.address, 0x4C447EEC)

    def test_ambiguous_or_uncalled_candidates_are_rejected(self) -> None:
        refs = ["orange_state_warning"]
        ambiguous = _fake_session(
            {
                0x1000: _fn("a", refs, [0x2000]),
                0x3000: _fn("b", refs, [0x2000]),
            }
        )
        patch, error = discover_orange_state_warning_patch(ambiguous)
        self.assertIsNone(patch)
        self.assertIn("multiple", error)

        uncalled = _fake_session({0x1000: _fn("a", refs, [])})
        patch, error = discover_orange_state_warning_patch(uncalled)
        self.assertIsNone(patch)
        self.assertIn("not verified", error)


if __name__ == "__main__":
    unittest.main()
