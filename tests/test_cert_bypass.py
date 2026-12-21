from __future__ import annotations

import hashlib
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from lk_analyzer.arch import DisassemblerBackend
from lk_analyzer.cert_bypass import (
    CertBypassError,
    MtklkImage,
    build_cert2_bypass,
    extract_existing_cert2,
    normalize_cert_bypass_mode,
    parse_cert2,
    try_apply_cert_bypass,
    verify_cert2_bypass_structure,
)
from lk_analyzer.config_manager import format_kconfig, load_kconfig
from lk_analyzer.containers import load_lk_binary
from lk_analyzer.models import (
    Architecture,
    ConfidenceLevel,
    FunctionInfo,
    InstructionSet,
)
from lk_analyzer.patcher import apply_safe_patch, export_patch_report_md
from lk_analyzer.regions import AddressSpace
from lk_analyzer.thumb_builder import Thumb2Builder
from lk_analyzer.ui_patcher import (
    LKUIPrimitives,
    apply_vivid_ui_patch,
    export_ui_patch_report_md,
)

MTK_MAGIC = 0x58881688
MTK_EXT_MAGIC = 0x58891689
BASE_VA = 0x40000000
PATCH_OFF = 0x10


def _der_tlv(tag: bytes, content: bytes) -> bytes:
    n = len(content)
    if n < 0x80:
        length = bytes([n])
    else:
        body = n.to_bytes((n.bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(body)]) + body
    return tag + length + content


def _bitstring(payload: bytes) -> bytes:
    return _der_tlv(b"\x03", b"\x00" + payload)


def _oid(n: int) -> bytes:
    return _der_tlv(b"\x06", bytes([0x2A, 0x03, n]))


def make_cert2(header_hash: bytes, image_hash: bytes, filler: int = 0x41) -> bytes:
    fields = []
    for i in range(21):
        if i == 9:
            fields.append(_oid(1))
        elif i == 10:
            fields.append(_bitstring(image_hash))
        elif i == 13:
            fields.append(_oid(4))
        elif i == 14:
            fields.append(_bitstring(header_hash))
        else:
            fields.append(_der_tlv(b"\x02", bytes([i])))
    inner = _der_tlv(b"\x30", b"".join(fields))
    signature = _der_tlv(b"\x03", b"\x00" + bytes([filler]) * 16)
    algo = _der_tlv(b"\x30", _oid(7))
    return _der_tlv(b"\x30", inner + algo + signature)


def make_header(
    name: str,
    data_size: int,
    *,
    image_group: int = 0,
    image_id: int = 0,
    list_end: int = 0,
    alignment: int = 16,
    memory_address: int = 0xFFFFFFFF,
    mode: int = 0xFFFFFFFF,
    extended: bool = True,
    ext_magic: int | None = None,
    header_size_field: int | None = None,
) -> bytes:
    header = bytearray(512)
    struct.pack_into("<I", header, 0, MTK_MAGIC)
    struct.pack_into("<I", header, 4, data_size & 0xFFFFFFFF)
    header[8 : 8 + len(name)] = name.encode("ascii")
    struct.pack_into("<I", header, 40, memory_address & 0xFFFFFFFF)
    struct.pack_into("<I", header, 44, mode & 0xFFFFFFFF)
    is_ext = extended if ext_magic is None else (ext_magic == MTK_EXT_MAGIC)
    struct.pack_into("<I", header, 48, MTK_EXT_MAGIC if is_ext else 0)
    struct.pack_into("<I", header, 52, header_size_field if header_size_field is not None else (512 if is_ext else 0))
    struct.pack_into("<I", header, 56, 1 if is_ext else 0)
    header[60] = image_id
    header[63] = image_group
    struct.pack_into("<I", header, 64, list_end)
    struct.pack_into("<I", header, 68, alignment if is_ext else 0)
    struct.pack_into("<I", header, 72, (data_size >> 32) & 0xFFFFFFFF)
    return bytes(header)


def _pad(data: bytes, alignment: int = 16) -> bytes:
    return data + b"\x00" * ((-len(data)) % alignment)


def build_synthetic_image(
    *,
    with_certs: bool = True,
    payload: bytes | None = None,
    bfbf_wrapper: bool = False,
    trailing: bytes = b"",
) -> bytes:
    if payload is None:
        payload = bytearray(b"\x00\xbf" * 32)
        payload[PATCH_OFF : PATCH_OFF + 2] = b"\x00\x20"
        payload = bytes(payload)

    lk_header = make_header("lk", len(payload), list_end=0 if with_certs else 1)
    parts = [lk_header + _pad(payload)]
    if with_certs:
        cert1 = b"\x30\x05\x02\x01\x01\x44\x45\x46"
        h1 = make_header("cert1", len(cert1), image_group=2, image_id=0, list_end=0, memory_address=0, mode=0)
        parts.append(h1 + _pad(cert1))

        header_hash = hashlib.sha256(lk_header[:512]).digest()
        image_hash = hashlib.sha256(_pad(payload)).digest()
        cert2 = make_cert2(header_hash, image_hash)
        h2 = make_header("cert2", len(cert2), image_group=2, image_id=2, list_end=1, memory_address=0, mode=0)
        parts.append(h2 + _pad(cert2))

    prefix = b""
    if bfbf_wrapper:
        prefix = b"BFBF" + b"\x00" * (0x4040 - 4)
    return prefix + b"".join(parts) + trailing


class _StubSession:
    def __init__(self, path: Path, base_va: int = BASE_VA) -> None:
        loaded = load_lk_binary(str(path))
        self.loaded = loaded
        self.report = SimpleNamespace(
            container=loaded.container,
            functions={
                base_va: FunctionInfo(
                    address=base_va,
                    end_address=base_va + len(loaded.payload),
                    size=len(loaded.payload),
                    isa=InstructionSet.THUMB,
                    name="test_fn",
                    name_confidence=ConfidenceLevel.INFERRED,
                    boundary_confidence=ConfidenceLevel.CONFIRMED,
                    discovery_source="test",
                )
            },
            arch=SimpleNamespace(architecture=Architecture.ARM32),
            base_info=SimpleNamespace(base_address=base_va),
        )
        self.addr_space = AddressSpace(loaded.payload, loaded.container, base_va)
        self.disassembler = DisassemblerBackend(Architecture.ARM32, "little")
        self.string_index = None

    def disassemble_function(self, func_addr: int, max_instructions: int = 300):
        fn = self.report.functions[func_addr]
        raw = self.addr_space.read_bytes(fn.address, fn.size)
        rows = []
        for ins in self.disassembler.disasm_range(raw, fn.address, fn.isa, detail=False, count=max_instructions):
            if ins.address >= fn.end_address:
                break
            rows.append(
                {
                    "address": f"0x{ins.address:08x}",
                    "bytes": ins.bytes.hex(),
                    "mnemonic": ins.mnemonic,
                    "operands": ins.op_str,
                    "annotation": "",
                }
            )
        return rows


def make_patch_config(session: _StubSession, cert_mode: str = "auto") -> dict:
    return {
        "CONFIG_BINARY_SHA256": session.report.container.sha256,
        "CONFIG_ARCH": "ARM32",
        "CONFIG_IMAGE_BASE_ADDR": f"0x{BASE_VA:08x}",
        "CONFIG_PATCH_MODE": "minimal",
        "CONFIG_PATCH_UI_THEME": "sunset",
        "CONFIG_PATCH_AUTO_BOOT_MENU": True,
        "CONFIG_PATCH_CERT_BYPASS": cert_mode,
        "CONFIG_PATCH_STRATEGY": "TEST_ONLY",
        "CONFIG_PATCH_INTEGRATION_ADDR": f"0x{BASE_VA + PATCH_OFF:08x}",
        "CONFIG_PATCH_ORIGINAL_BYTES": "0020",
        "CONFIG_PATCH_REPLACEMENT_BYTES": "00bf",
        "CONFIG_PATCH_READY": True,
        "CONFIG_PATCH_ISA": "Thumb",
    }


class Cert2ModuleTests(unittest.TestCase):
    def test_parse_cert2_and_roundtrip(self) -> None:
        hh = hashlib.sha256(b"header").digest()
        ih = hashlib.sha256(b"image").digest()
        raw = make_cert2(hh, ih)
        cert = parse_cert2(raw)
        self.assertEqual(cert.header_hash, hh)
        self.assertEqual(cert.image_hash, ih)
        self.assertTrue(cert.matches(hh, ih))
        self.assertEqual(cert.encode_with_hashes(hh, ih), raw)
        self.assertEqual(parse_cert2(cert.encode_with_hashes(ih, hh)).header_hash, ih)

    def test_synthetic_image_roundtrip_and_status(self) -> None:
        raw = build_synthetic_image()
        img = MtklkImage.parse(raw)
        self.assertEqual([p.name for p in img.partitions], ["lk"])
        self.assertEqual([c.name for c in img.partitions[0].certs], ["cert1", "cert2"])
        self.assertTrue(img.partitions[0].cert2_status())
        self.assertEqual(img.serialize(), raw)

        out, res = try_apply_cert_bypass(raw, "auto")
        self.assertIs(out, raw)
        self.assertEqual(res.status, "already_valid")
        self.assertFalse(res.applied)

        out2, res2 = try_apply_cert_bypass(raw, "off")
        self.assertIs(out2, raw)
        self.assertEqual(res2.status, "disabled")

        out3, res3 = try_apply_cert_bypass(b"\x7fELF" + b"\x00" * 600, "override")
        self.assertEqual(res3.status, "not_applicable")
        self.assertFalse(res3.is_mtk_container)

    def test_bypass_override_and_wrap_structure(self) -> None:
        raw = build_synthetic_image()
        patched = bytearray(raw)
        patched[0x200 + PATCH_OFF] ^= 0xFF
        patched = bytes(patched)
        original_cert2 = MtklkImage.parse(raw).partitions[0].cert2.data

        for mode in ("override", "wrap"):
            with self.subTest(mode=mode):
                out, res = try_apply_cert_bypass(patched, mode, target_partition="lk", target_payload_offset=0x200)
                self.assertEqual(res.status, "bypassed", res.errors)
                self.assertTrue(res.applied)
                self.assertTrue(res.structure_verified)
                self.assertEqual(res.bypassed_partitions, ["lk"])
                self.assertEqual(res.target_partition, "lk")
                self.assertGreater(res.size_delta, 0)
                self.assertEqual(res.new_size, len(out))

                rebuilt = MtklkImage.parse(out)
                lk = rebuilt.partitions[0]
                self.assertEqual(lk.data, patched[0x200 : 0x200 + len(lk.data)])
                self.assertEqual(len(lk.certs), 2)
                hh, ih = lk.compute_hashes()
                ok, detail = verify_cert2_bypass_structure(original_cert2, lk.cert2.data, hh, ih, mode)
                self.assertTrue(ok, detail)
                other = "wrap" if mode == "override" else "override"
                ok2, _ = verify_cert2_bypass_structure(original_cert2, lk.cert2.data, hh, ih, other)
                self.assertFalse(ok2)

    def test_corrupt_cert2_is_fatal_for_target(self) -> None:
        raw = bytearray(build_synthetic_image())
        cert2_hdr_off = 0x200 + 0x40 + 0x200 + 0x10 + 0x200
        img = MtklkImage.parse(bytes(raw))
        cert2_data_off = img.partitions[0].cert2.data_offset
        raw[cert2_data_off] ^= 0xFF
        patched = bytearray(raw)
        patched[0x200 + PATCH_OFF] ^= 0xFF
        out, res = try_apply_cert_bypass(bytes(patched), "override", target_partition="lk")
        self.assertEqual(res.status, "error")
        self.assertFalse(res.applied)
        self.assertEqual(out, bytes(patched))
        self.assertTrue(res.errors)
        del cert2_hdr_off

    def test_bfbf_prefix_and_trailing_bytes_preserved(self) -> None:
        raw = build_synthetic_image(bfbf_wrapper=True, trailing=b"\xAA" * 48)
        img = MtklkImage.parse(raw)
        self.assertEqual(len(img.prefix), 0x4040)
        self.assertEqual(img.trailing, b"\xAA" * 48)
        self.assertEqual(img.serialize(), raw)

        patched = bytearray(raw)
        patched[0x4040 + 0x200 + PATCH_OFF] ^= 0xFF
        out, res = try_apply_cert_bypass(bytes(patched), "override", target_partition="lk")
        self.assertEqual(res.status, "bypassed", res.errors)
        self.assertTrue(out.startswith(raw[:0x4040]))
        self.assertTrue(out.endswith(b"\xAA" * 48))
        rebuilt = MtklkImage.parse(out)
        self.assertEqual(rebuilt.partitions[0].data[PATCH_OFF], patched[0x4040 + 0x200 + PATCH_OFF])

    def test_trailing_zero_padding_absorbs_cert_growth(self) -> None:
        raw = build_synthetic_image(trailing=b"\x00" * 4096)
        img = MtklkImage.parse(raw)
        self.assertEqual(len(img.trailing), 4096)
        patched = bytearray(raw)
        patched[0x200 + PATCH_OFF] ^= 0xFF
        out, res = try_apply_cert_bypass(bytes(patched), "override", target_partition="lk")
        self.assertEqual(res.status, "bypassed", res.errors)
        self.assertEqual(len(out), len(raw))
        self.assertEqual(res.size_delta, 0)
        self.assertGreater(res.trailing_zero_padding_trimmed, 0)
        rebuilt = MtklkImage.parse(out)
        self.assertEqual(len(rebuilt.trailing), 4096 - res.trailing_zero_padding_trimmed)
        self.assertFalse(any(rebuilt.trailing))
        hh, ih = rebuilt.partitions[0].compute_hashes()
        ok, detail = verify_cert2_bypass_structure(
            img.partitions[0].cert2.data, rebuilt.partitions[0].cert2.data, hh, ih, "override"
        )
        self.assertTrue(ok, detail)
        self.assertTrue(any("absorbed" in n for n in res.notes))

    def test_nonzero_trailing_bytes_are_not_trimmed(self) -> None:
        raw = build_synthetic_image(trailing=b"\x00" * 64 + b"\xAA" * 32)
        patched = bytearray(raw)
        patched[0x200 + PATCH_OFF] ^= 0xFF
        out, res = try_apply_cert_bypass(bytes(patched), "override", target_partition="lk")
        self.assertEqual(res.status, "bypassed", res.errors)
        self.assertEqual(res.trailing_zero_padding_trimmed, 0)
        self.assertGreater(len(out), len(raw))
        self.assertTrue(out.endswith(b"\x00" * 64 + b"\xAA" * 32))

    def test_rebypass_already_wrapped_image(self) -> None:
        raw = build_synthetic_image()
        patched = bytearray(raw)
        patched[0x200 + PATCH_OFF] ^= 0xFF
        wrapped, res = try_apply_cert_bypass(bytes(patched), "wrap", target_partition="lk")
        self.assertEqual(res.status, "bypassed", res.errors)
        self.assertTrue(res.applied)
        lk_wrapped = MtklkImage.parse(wrapped).partitions[0]
        genuine = extract_existing_cert2(lk_wrapped.cert2.data)
        self.assertIsNotNone(genuine)
        self.assertEqual(genuine.raw, MtklkImage.parse(raw).partitions[0].cert2.data)

        out_same, res_same = try_apply_cert_bypass(wrapped, "wrap", target_partition="lk")
        self.assertEqual(res_same.status, "already_valid")
        self.assertIs(out_same, wrapped)
        self.assertEqual(res_same.entries[0].status, "already_matching")

        patched2 = bytearray(wrapped)
        patched2[0x200 + PATCH_OFF + 4] ^= 0xFF
        out2, res2 = try_apply_cert_bypass(bytes(patched2), "override", target_partition="lk")
        self.assertEqual(res2.status, "bypassed", res2.errors)
        self.assertTrue(res2.applied)
        self.assertEqual(res2.effective_mode, "wrap")
        self.assertEqual(res2.entries[0].mode, "wrap")
        rebuilt = MtklkImage.parse(out2)
        lk2 = rebuilt.partitions[0]
        hh, ih = lk2.compute_hashes()
        ok, detail = verify_cert2_bypass_structure(genuine.raw, lk2.cert2.data, hh, ih, "wrap")
        self.assertTrue(ok, detail)
        prefix_end = lk_wrapped.cert2.data.index(genuine.raw) + len(genuine.raw)
        self.assertEqual(lk2.cert2.data[:prefix_end], lk_wrapped.cert2.data[:prefix_end])
        self.assertEqual(len(lk2.cert2.data), len(lk_wrapped.cert2.data))
        self.assertNotEqual(lk2.cert2.data, lk_wrapped.cert2.data)

    def test_normalize_modes(self) -> None:
        self.assertEqual(normalize_cert_bypass_mode(None), "auto")
        self.assertEqual(normalize_cert_bypass_mode(""), "auto")
        self.assertEqual(normalize_cert_bypass_mode("OVERRIDE"), "override")
        self.assertEqual(normalize_cert_bypass_mode("wrap"), "wrap")
        self.assertEqual(normalize_cert_bypass_mode("off"), "off")
        self.assertEqual(normalize_cert_bypass_mode(False), "off")
        with self.assertRaises(CertBypassError):
            normalize_cert_bypass_mode("bogus")

    def test_kconfig_roundtrip_cert_bypass_key(self) -> None:
        text = format_kconfig({"CONFIG_PATCH_CERT_BYPASS": "wrap", "CONFIG_PATCH_MODE": "minimal"})
        self.assertIn('CONFIG_PATCH_CERT_BYPASS="wrap"', text)
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "dev.config"
            p.write_text(text, encoding="utf-8")
            loaded = load_kconfig(str(p))
        self.assertEqual(loaded["CONFIG_PATCH_CERT_BYPASS"], "wrap")
        self.assertNotIn("CONFIG_PATCH_EXTRA_ADDR", loaded)

    def test_build_cert2_bypass_rejects_bad_mode(self) -> None:
        raw = build_synthetic_image()
        cert = parse_cert2(MtklkImage.parse(raw).partitions[0].cert2.data)
        with self.assertRaises(CertBypassError):
            build_cert2_bypass(cert, b"\x00" * 32, b"\x11" * 32, "bogus")


class PatcherCertBypassIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)
        self.src = self.tmp / "lk.img"
        self.src.write_bytes(build_synthetic_image())
        self.session = _StubSession(self.src)

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_auto_override_writes_bypassed_image(self) -> None:
        orig = self.src.read_bytes()
        cfg = make_patch_config(self.session, "auto")
        out_path = self.tmp / "out" / "lk_patched.img"
        res = apply_safe_patch(
            self.session,
            cfg,
            output_path=str(out_path),
            backup_dir=str(self.tmp / "backups"),
            dry_run=False,
            cert_bypass_mode="auto",
        )
        self.assertTrue(res.success, res.errors)
        self.assertEqual(res.original_size, len(orig))
        self.assertGreater(res.patched_size, len(orig))
        self.assertEqual(res.cert_bypass["status"], "bypassed")
        self.assertEqual(res.cert_bypass["effective_mode"], "override")
        self.assertTrue(res.cert_bypass["structure_verified"])
        self.assertTrue(all(c["passed"] for c in res.post_checks))

        written = out_path.read_bytes()
        self.assertEqual(len(written), res.patched_size)
        self.assertEqual(hashlib.sha256(written).hexdigest(), res.patched_sha256)
        self.assertTrue(Path(res.backup_path).is_file())
        self.assertEqual(Path(res.backup_path).read_bytes(), orig)

        rebuilt = MtklkImage.parse(written)
        lk = rebuilt.partitions[0]
        expected_payload = bytearray(orig[0x200 : 0x200 + len(lk.data)])
        self.assertEqual(orig[0x200 + PATCH_OFF : 0x200 + PATCH_OFF + 2], b"\x00\x20")
        expected_payload[PATCH_OFF : PATCH_OFF + 2] = b"\x00\xbf"
        self.assertEqual(lk.data, bytes(expected_payload))
        self.assertFalse(lk.cert2_status())
        original_cert2 = MtklkImage.parse(orig).partitions[0].cert2.data
        hh, ih = lk.compute_hashes()
        ok, detail = verify_cert2_bypass_structure(original_cert2, lk.cert2.data, hh, ih, "override")
        self.assertTrue(ok, detail)

        report_path = self.tmp / "reports" / "patch.md"
        export_patch_report_md(res, str(report_path))
        report = report_path.read_text(encoding="utf-8")
        self.assertIn("Cert2 Secure-Boot Certificate Bypass", report)
        self.assertIn("cert2_secure_boot_bypass_applied", report)

    def test_wrap_mode(self) -> None:
        cfg = make_patch_config(self.session, "wrap")
        res = apply_safe_patch(
            self.session,
            cfg,
            output_path=str(self.tmp / "wrap.img"),
            backup_dir=str(self.tmp / "backups"),
            dry_run=False,
            cert_bypass_mode="wrap",
        )
        self.assertTrue(res.success, res.errors)
        self.assertEqual(res.cert_bypass["effective_mode"], "wrap")
        self.assertEqual(res.cert_bypass["bypassed_partitions"], ["lk"])
        rebuilt = MtklkImage.parse((self.tmp / "wrap.img").read_bytes())
        hh, ih = rebuilt.partitions[0].compute_hashes()
        ok, detail = verify_cert2_bypass_structure(
            MtklkImage.parse(self.src.read_bytes()).partitions[0].cert2.data,
            rebuilt.partitions[0].cert2.data,
            hh,
            ih,
            "wrap",
        )
        self.assertTrue(ok, detail)

    def test_off_mode_keeps_legacy_behavior_with_warning(self) -> None:
        orig = self.src.read_bytes()
        cfg = make_patch_config(self.session, "off")
        out_path = self.tmp / "off.img"
        res = apply_safe_patch(
            self.session,
            cfg,
            output_path=str(out_path),
            backup_dir=str(self.tmp / "backups"),
            dry_run=False,
            cert_bypass_mode="off",
        )
        self.assertTrue(res.success, res.errors)
        self.assertEqual(res.cert_bypass["status"], "disabled")
        self.assertEqual(res.patched_size, len(orig))
        self.assertTrue(any("disabled" in w.lower() for w in res.warnings))
        self.assertTrue(any(c["check"] == "cert2_secure_boot_bypass_disabled" for c in res.post_checks))
        written = out_path.read_bytes()
        self.assertEqual(len(written), len(orig))
        diffs = [i for i in range(len(orig)) if orig[i] != written[i]]
        self.assertEqual(diffs, [0x200 + PATCH_OFF + 1])

    def test_dry_run_reports_bypass_without_writing(self) -> None:
        cfg = make_patch_config(self.session, "auto")
        out_path = self.tmp / "dry.img"
        res = apply_safe_patch(
            self.session,
            cfg,
            output_path=str(out_path),
            backup_dir=str(self.tmp / "backups"),
            dry_run=True,
            cert_bypass_mode="auto",
        )
        self.assertTrue(res.success, res.errors)
        self.assertTrue(res.dry_run)
        self.assertTrue(res.cert_bypass["applied"])
        self.assertEqual(res.cert_bypass["status"], "bypassed")
        self.assertFalse(out_path.exists())
        self.assertIsNone(res.backup_path)

    def test_cert_bypass_failure_aborts_without_output(self) -> None:
        raw = bytearray(self.src.read_bytes())
        img = MtklkImage.parse(bytes(raw))
        raw[img.partitions[0].cert2.data_offset] ^= 0xFF
        self.src.write_bytes(bytes(raw))
        session = _StubSession(self.src)
        cfg = make_patch_config(session, "auto")
        out_path = self.tmp / "should_not_exist.img"
        res = apply_safe_patch(
            session,
            cfg,
            output_path=str(out_path),
            backup_dir=str(self.tmp / "backups"),
            dry_run=False,
            cert_bypass_mode="auto",
        )
        self.assertFalse(res.success)
        self.assertEqual(res.cert_bypass["status"], "error")
        self.assertFalse(out_path.exists())
        self.assertTrue(res.errors)

    def test_vivid_ui_patch_path_applies_cert_bypass(self) -> None:
        menu_va = BASE_VA + 0x20
        prim = LKUIPrimitives(
            ready=True,
            pixel_format="RGB565",
            bpp=2,
            menu_func_addr=menu_va,
            menu_func_span=0x20,
            menu_isa=InstructionSet.THUMB,
            video_set_cursor_addr=BASE_VA + 0x100,
            video_printf_addr=BASE_VA + 0x110,
            mt_disp_power_addr=BASE_VA + 0x120,
            backlight_on_addr=BASE_VA + 0x130,
            key_detect_addr=BASE_VA + 0x140,
            mdelay_addr=BASE_VA + 0x150,
        )
        builder = Thumb2Builder(menu_va)
        builder.push_w(0x4FF8)
        for target in (
            prim.video_set_cursor_addr,
            prim.video_printf_addr,
            prim.mt_disp_power_addr,
            prim.backlight_on_addr,
            prim.key_detect_addr,
            prim.mdelay_addr,
        ):
            builder.bl_abs(target)
        builder.pop_w(0x8FF0)
        code = builder.finalize()
        self.assertEqual(len(code), 0x20)

        orig = self.src.read_bytes()
        out_path = self.tmp / "vivid_out" / "vivid.img"
        with mock.patch("lk_analyzer.ui_patcher.discover_ui_primitives", return_value=prim), mock.patch(
            "lk_analyzer.ui_patcher.build_vivid_menu_payload", return_value=(code, {})
        ):
            res = apply_vivid_ui_patch(
                self.session,
                theme_name="sunset",
                output_path=str(out_path),
                backup_dir=str(self.tmp / "vivid_backups"),
                include_auto_menu_trigger=False,
                dry_run=False,
                cert_bypass_mode="auto",
            )
        self.assertTrue(res.success, res.errors)
        self.assertEqual(res.cert_bypass["status"], "bypassed")
        self.assertEqual(res.cert_bypass["effective_mode"], "override")
        self.assertTrue(res.cert_bypass["structure_verified"])
        self.assertTrue(any(c["check"] == "cert2_secure_boot_bypass_applied" for c in res.verification_checks))
        self.assertGreater(res.patched_size, len(orig))

        written = out_path.read_bytes()
        self.assertEqual(len(written), res.patched_size)
        self.assertEqual(hashlib.sha256(written).hexdigest(), res.patched_sha256)
        rebuilt = MtklkImage.parse(written)
        lk = rebuilt.partitions[0]
        self.assertEqual(lk.data[0x20:0x40], code)
        original_cert2 = MtklkImage.parse(orig).partitions[0].cert2.data
        hh, ih = lk.compute_hashes()
        ok, detail = verify_cert2_bypass_structure(original_cert2, lk.cert2.data, hh, ih, "override")
        self.assertTrue(ok, detail)

        report_path = self.tmp / "vivid_reports" / "ui_patch.md"
        export_ui_patch_report_md(res, str(report_path))
        report = report_path.read_text(encoding="utf-8")
        self.assertIn("Cert2 Secure-Boot Certificate Bypass", report)
        self.assertIn("cert2_secure_boot_bypass_applied", report)

    def test_padded_partition_dump_keeps_original_file_size(self) -> None:
        base = build_synthetic_image()
        orig = base + b"\x00" * (0x4000 - len(base))
        src = self.tmp / "lk_padded_b.img"
        src.write_bytes(orig)
        session = _StubSession(src)
        cfg = make_patch_config(session, "auto")
        out_path = self.tmp / "padded_out.img"
        res = apply_safe_patch(
            session,
            cfg,
            output_path=str(out_path),
            backup_dir=str(self.tmp / "backups_p"),
            dry_run=False,
            cert_bypass_mode="auto",
        )
        self.assertTrue(res.success, res.errors)
        self.assertEqual(res.cert_bypass["status"], "bypassed")
        self.assertEqual(res.patched_size, len(orig))
        self.assertEqual(out_path.stat().st_size, len(orig))
        self.assertGreater(res.cert_bypass["trailing_zero_padding_trimmed"], 0)
        rebuilt = MtklkImage.parse(out_path.read_bytes())
        hh, ih = rebuilt.partitions[0].compute_hashes()
        ok, detail = verify_cert2_bypass_structure(
            MtklkImage.parse(orig).partitions[0].cert2.data,
            rebuilt.partitions[0].cert2.data,
            hh,
            ih,
            "override",
        )
        self.assertTrue(ok, detail)

    def test_image_without_certs_needs_no_bypass(self) -> None:
        src = self.tmp / "nocerts.img"
        src.write_bytes(build_synthetic_image(with_certs=False))
        session = _StubSession(src)
        cfg = make_patch_config(session, "auto")
        out_path = self.tmp / "nocerts_out.img"
        res = apply_safe_patch(
            session,
            cfg,
            output_path=str(out_path),
            backup_dir=str(self.tmp / "backups"),
            dry_run=False,
            cert_bypass_mode="auto",
        )
        self.assertTrue(res.success, res.errors)
        self.assertEqual(res.cert_bypass["status"], "no_cert2")
        self.assertFalse(res.cert_bypass["applied"])
        self.assertEqual(res.patched_size, src.stat().st_size)
        self.assertTrue(any(c["check"] == "cert2_secure_boot_bypass_not_required" for c in res.post_checks))


if __name__ == "__main__":
    unittest.main()
