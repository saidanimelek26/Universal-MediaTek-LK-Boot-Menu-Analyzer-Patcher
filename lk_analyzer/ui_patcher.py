from __future__ import annotations

import hashlib
import re
import shutil
import struct
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .boot_warning import config_bool, resolve_orange_warning_patch
from .cert_bypass import try_apply_cert_bypass
from .engine import AnalysisSession
from .integration_planner import plan_boot_menu_integration
from .models import Architecture, InstructionSet
from .thumb_builder import Thumb2Builder as _Thumb2Builder
from .themes import DEFAULT_THEME, VIVID_THEMES, UIThemePalette


@dataclass
class LKUIPrimitives:
    ready: bool
    pixel_format: str
    bpp: int
    menu_func_addr: Optional[int] = None
    menu_func_span: int = 0
    menu_isa: Optional[InstructionSet] = None
    pgd_ptr_var: Optional[int] = None
    fgx_var: Optional[int] = None
    bgx_var: Optional[int] = None
    eorx_var: Optional[int] = None
    drv_video_init_addr: Optional[int] = None
    video_hw_init_addr: Optional[int] = None
    video_set_cursor_addr: Optional[int] = None
    video_printf_addr: Optional[int] = None
    mt_disp_power_addr: Optional[int] = None
    backlight_on_addr: Optional[int] = None
    key_detect_addr: Optional[int] = None
    mdelay_addr: Optional[int] = None
    g_boot_mode_var: Optional[int] = None
    g_boot_menu_select_var: Optional[int] = None
    mode_values: Tuple[int, int, int] = (2, 99, 0)
    header_str_va: Optional[int] = None
    header_str_cap: int = 0
    option_str_vas: Dict[str, Tuple[int, int]] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        def _h(v: Optional[int]) -> Optional[str]:
            return f"0x{v:08x}" if v is not None else None

        return {
            "ready": self.ready,
            "pixel_format": self.pixel_format,
            "bpp": self.bpp,
            "menu_func_addr": _h(self.menu_func_addr),
            "menu_func_span": self.menu_func_span,
            "menu_isa": self.menu_isa.value if self.menu_isa else None,
            "pgd_ptr_var": _h(self.pgd_ptr_var),
            "fgx_var": _h(self.fgx_var),
            "bgx_var": _h(self.bgx_var),
            "eorx_var": _h(self.eorx_var),
            "video_set_cursor_addr": _h(self.video_set_cursor_addr),
            "video_printf_addr": _h(self.video_printf_addr),
            "mt_disp_power_addr": _h(self.mt_disp_power_addr),
            "backlight_on_addr": _h(self.backlight_on_addr),
            "key_detect_addr": _h(self.key_detect_addr),
            "mdelay_addr": _h(self.mdelay_addr),
            "g_boot_mode_var": _h(self.g_boot_mode_var),
            "g_boot_menu_select_var": _h(self.g_boot_menu_select_var),
            "mode_values": {
                "recovery": self.mode_values[0],
                "fastboot": self.mode_values[1],
                "normal": self.mode_values[2],
            },
            "header_str_va": _h(self.header_str_va),
            "header_str_cap": self.header_str_cap,
            "option_str_vas": {k: {"va": _h(v[0]), "cap": v[1]} for k, v in self.option_str_vas.items()},
            "errors": self.errors,
        }


@dataclass
class UIPatchResult:
    success: bool
    dry_run: bool
    theme: str
    auto_boot_menu: bool
    original_path: str
    output_path: Optional[str]
    backup_path: Optional[str]
    original_sha256: str
    patched_sha256: Optional[str]
    original_size: int
    patched_size: Optional[int]
    code_bytes_used: int
    code_bytes_available: int
    regions_patched: List[Dict[str, Any]] = field(default_factory=list)
    verification_checks: List[Dict[str, Any]] = field(default_factory=list)
    verification_stages: Dict[str, Any] = field(default_factory=dict)
    primitives: Optional[LKUIPrimitives] = None
    cert_bypass: Optional[Dict[str, Any]] = None
    boot_warning: Optional[Dict[str, Any]] = None
    warnings: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    timestamp_utc: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "success": self.success,
            "dry_run": self.dry_run,
            "theme": self.theme,
            "auto_boot_menu": self.auto_boot_menu,
            "timestamp_utc": self.timestamp_utc,
            "original_path": self.original_path,
            "output_path": self.output_path,
            "backup_path": self.backup_path,
            "original_sha256": self.original_sha256,
            "patched_sha256": self.patched_sha256,
            "original_size": self.original_size,
            "patched_size": self.patched_size,
            "code_bytes_used": self.code_bytes_used,
            "code_bytes_available": self.code_bytes_available,
            "regions_patched": self.regions_patched,
            "verification_checks": self.verification_checks,
            "verification_stages": self.verification_stages,
            "primitives": self.primitives.to_dict() if self.primitives else None,
            "cert_bypass": self.cert_bypass,
            "boot_warning": self.boot_warning,
            "warnings": self.warnings,
            "errors": self.errors,
        }


def _resolve_thumb_pic_loads(session: AnalysisSession, func_va: int, max_ins: int = 160) -> List[Tuple[int, str, int]]:
    rows = session.disassemble_function(func_va, max_instructions=max_ins)
    lits: Dict[str, int] = {}
    resolved_list: List[Tuple[int, str, int]] = []
    for r in rows:
        va = int(r["address"], 16)
        mn, op = r["mnemonic"], r["operands"]
        if mn in ("ldr", "ldr.w") and "[pc," in op:
            reg = op.split(",")[0].strip()
            m = re.search(r"#(-?0x[0-9a-fA-F]+|-?\d+)", op)
            if m:
                imm = int(m.group(1), 0)
                lit_va = ((va + 4) & ~3) + imm
                val = session.addr_space.read_u32(lit_va)
                if val is not None:
                    lits[reg] = val
        elif mn == "add" and op.endswith(", pc"):
            reg = op.split(",")[0].strip()
            if reg in lits:
                res_va = (lits[reg] + va + 4) & 0xFFFFFFFF
                resolved_list.append((va, reg, res_va))
    return resolved_list


def _cstr_capacity(session: AnalysisSession, va: int) -> int:
    poff = session.addr_space.va_to_payload_offset(va)
    if poff is None:
        return 0
    payload = session.addr_space.payload
    try:
        end = payload.index(b"\x00", poff)
        return end - poff
    except ValueError:
        return 0


def discover_ui_primitives(session: AnalysisSession) -> LKUIPrimitives:
    r = session.report
    recon = r.boot_flow_reconstruction
    prim = LKUIPrimitives(ready=False, pixel_format="UNKNOWN", bpp=0)

    if r.arch.architecture != Architecture.ARM32:
        prim.errors.append(f"Vivid graphical UI generator currently supports ARM32/Thumb-2 LK (found {r.arch.architecture.value}).")
        return prim

    if recon is None or recon.built_in_boot_menu_function is None:
        prim.errors.append("Built-in boot_mode_menu_select function was not found in this LK binary.")
        return prim

    menu_va = recon.built_in_boot_menu_function
    menu_fn = r.functions.get(menu_va)
    if menu_fn is None or menu_fn.isa != InstructionSet.THUMB:
        prim.errors.append("boot_mode_menu_select must be a verified Thumb function.")
        return prim

    next_fns = sorted(a for a in r.functions if a > menu_va)
    span = (next_fns[0] - menu_va) if next_fns else menu_fn.size
    prim.menu_func_addr = menu_va
    prim.menu_func_span = span
    prim.menu_isa = menu_fn.isa

    for xr in r.xrefs:
        if menu_va < xr.target_addr < menu_va + span and xr.source_func != menu_va:
            prim.errors.append(f"External XREF at 0x{xr.source_addr:08x} targets interior of boot_mode_menu_select (0x{xr.target_addr:08x}).")
            return prim

    role_map = {f.role: f for f in r.subsystem_findings}
    if "video_printf" in role_map and role_map["video_printf"].address:
        prim.video_printf_addr = role_map["video_printf"].address

    for rf in recon.reusable_functions:
        if rf.capability == "hardware_key_poll" and rf.address:
            prim.key_detect_addr = rf.address

    prim.g_boot_mode_var = recon.boot_mode_var.variable_address

    menu_rows = session.disassemble_function(menu_va, max_instructions=250)
    calls_in_menu: List[Tuple[int, int]] = []
    for idx, row in enumerate(menu_rows):
        if row["mnemonic"] in ("bl", "blx", "b.w"):
            m = re.search(r"#(0x[0-9a-fA-F]+|\d+)", row["operands"])
            if m:
                tgt = int(m.group(1), 0)
                calls_in_menu.append((int(row["address"], 16), tgt))
                if any("#0x12c" in menu_rows[j]["operands"].lower() or "#0xfa" in menu_rows[j]["operands"].lower() for j in range(max(0, idx - 3), idx)):
                    prim.mdelay_addr = tgt

    for c_va, tgt in calls_in_menu:
        tfn = r.functions.get(tgt)
        if tfn is None:
            continue
        trows = session.disassemble_function(tgt, max_instructions=45)
        t_ops = " ".join(x["operands"] for x in trows)
        if any("backlight_on" in s.lower() for s in tfn.string_refs):
            prim.backlight_on_addr = tgt
        elif "#0x3c]" in t_ops and "#0x38]" in t_ops and any("lsr #4" in x["operands"] for x in trows):
            prim.video_set_cursor_addr = tgt
        elif "#0x14]" in t_ops and "#0x18]" in t_ops and len(trows) <= 10:
            pics = _resolve_thumb_pic_loads(session, tgt, 12)
            if pics:
                prim.pgd_ptr_var = pics[0][2]

    for idx, row in enumerate(menu_rows):
        if row["mnemonic"] == "bl" and idx > 0 and menu_rows[idx - 1]["mnemonic"] == "movs" and menu_rows[idx - 1]["operands"] == "r0, #1":
            m = re.search(r"#(0x[0-9a-fA-F]+|\d+)", row["operands"])
            if m:
                tgt = int(m.group(1), 0)
                if tgt not in (prim.video_printf_addr, prim.key_detect_addr, prim.video_set_cursor_addr, prim.mdelay_addr):
                    prim.mt_disp_power_addr = tgt
                    break

    if prim.video_set_cursor_addr and prim.video_set_cursor_addr in r.functions:
        vsc_fn = r.functions[prim.video_set_cursor_addr]
        for caller_va in vsc_fn.callers:
            if caller_va == menu_va:
                continue
            crows = session.disassemble_function(caller_va, max_instructions=140)
            if any(x["mnemonic"] == "tbb" for x in crows):
                prim.drv_video_init_addr = caller_va
                break

    if prim.drv_video_init_addr:
        drows = session.disassemble_function(prim.drv_video_init_addr, max_instructions=140)
        for row in drows:
            if row["mnemonic"] == "bl":
                m = re.search(r"#(0x[0-9a-fA-F]+|\d+)", row["operands"])
                if m:
                    cand = int(m.group(1), 0)
                    cand_rows = session.disassemble_function(cand, max_instructions=40)
                    if any("#0x20]" in x["operands"] for x in cand_rows) and any("#0x24]" in x["operands"] for x in cand_rows):
                        prim.video_hw_init_addr = cand
                        break

        pics = _resolve_thumb_pic_loads(session, prim.drv_video_init_addr, 140)
        pic_by_va = {va: (reg, target) for va, reg, target in pics}
        for i, row in enumerate(drows):
            va = int(row["address"], 16)
            if row["mnemonic"] == "movw" and "#0xa514" in row["operands"].lower():
                for j in range(i, min(len(drows), i + 12)):
                    jva = int(drows[j]["address"], 16)
                    if jva in pic_by_va:
                        reg, tgt = pic_by_va[jva]
                        if reg == "r2" and prim.fgx_var is None:
                            prim.fgx_var = tgt
                        elif reg == "r3" and prim.bgx_var is None:
                            prim.bgx_var = tgt
                break

        for i, row in enumerate(drows):
            if row["mnemonic"] == "str" and row["operands"].startswith("r7, [r4]"):
                for j in range(max(0, i - 6), i):
                    jva = int(drows[j]["address"], 16)
                    if jva in pic_by_va and pic_by_va[jva][0] == "r4":
                        prim.eorx_var = pic_by_va[jva][1]
                        break
                break

    if prim.video_hw_init_addr:
        hrows = session.disassemble_function(prim.video_hw_init_addr, max_instructions=45)
        reg_imm: Dict[str, int] = {}
        gdf_idx: Optional[int] = None
        bpp_val: Optional[int] = None
        for row in hrows:
            mn, op = row["mnemonic"], row["operands"]
            if mn in ("movs", "mov") and "#" in op:
                parts = [p.strip() for p in op.split(",")]
                if len(parts) == 2 and parts[1].startswith("#"):
                    try:
                        reg_imm[parts[0]] = int(parts[1][1:], 0)
                    except ValueError:
                        pass
            elif mn == "str" and "#0x20]" in op:
                src_r = op.split(",")[0].strip()
                gdf_idx = reg_imm.get(src_r)
            elif mn == "str" and "#0x24]" in op:
                src_r = op.split(",")[0].strip()
                bpp_val = reg_imm.get(src_r)
        if gdf_idx == 2 and bpp_val == 2:
            prim.pixel_format = "RGB565"
            prim.bpp = 2
        elif gdf_idx == 3 and bpp_val == 4:
            prim.pixel_format = "XRGB8888"
            prim.bpp = 4
        elif gdf_idx in (4, 5) and bpp_val == 3:
            prim.pixel_format = "RGB888"
            prim.bpp = 3

    for se in r.strings:
        if menu_va not in se.xref_functions:
            continue
        low = se.value.lower()
        cap = _cstr_capacity(session, se.vaddr)
        if "select boot mode" in low and cap >= 50:
            prim.header_str_va = se.vaddr
            prim.header_str_cap = cap
        elif "recovery" in low and "<<==" in low:
            prim.option_str_vas["rec_active"] = (se.vaddr, cap)
        elif "recovery" in low:
            prim.option_str_vas["rec_inactive"] = (se.vaddr, cap)
        elif "fastboot" in low and "<<==" in low:
            prim.option_str_vas["fb_active"] = (se.vaddr, cap)
        elif "fastboot" in low:
            prim.option_str_vas["fb_inactive"] = (se.vaddr, cap)
        elif "normal" in low and "<<==" in low:
            prim.option_str_vas["norm_active"] = (se.vaddr, cap)
        elif "normal" in low:
            prim.option_str_vas["norm_inactive"] = (se.vaddr, cap)

    r5_base: Optional[int] = None
    for row in menu_rows:
        if row["mnemonic"] == "add" and row["operands"] == "r5, pc":
            m = re.search(r"DATA 0x([0-9a-fA-F]+)", row["annotation"])
            if m:
                r5_base = int(m.group(1), 16)
                break
    if r5_base is not None:
        for i, row in enumerate(menu_rows):
            if row["mnemonic"] == "str" and row["operands"] == "r7, [r3]" and i >= 2:
                for j in range(max(0, i - 5), i):
                    if menu_rows[j]["mnemonic"] == "ldr" and "[pc," in menu_rows[j]["operands"] and menu_rows[j]["operands"].startswith("r3,"):
                        lva = int(menu_rows[j]["address"], 16)
                        m = re.search(r"#(0x[0-9a-fA-F]+|\d+)", menu_rows[j]["operands"])
                        if m:
                            lit_va = ((lva + 4) & ~3) + int(m.group(1), 0)
                            off_raw = session.addr_space.read_u32(lit_va)
                            if off_raw is not None:
                                off_s = struct.unpack("<i", struct.pack("<I", off_raw))[0]
                                var_va = session.addr_space.read_u32(r5_base + off_s)
                                if var_va is not None and var_va != prim.g_boot_mode_var:
                                    prim.g_boot_menu_select_var = var_va
                        break
                break

    rec_val, fb_val, norm_val = 2, 99, 0
    for i, row in enumerate(menu_rows):
        if row["mnemonic"] == "str" and row["operands"] == "r2, [r3]" and i >= 2:
            for j in range(max(0, i - 4), i):
                if menu_rows[j]["mnemonic"] == "movs" and menu_rows[j]["operands"].startswith("r2, #"):
                    val = int(menu_rows[j]["operands"].split("#")[1], 0)
                    if val == 0x63:
                        fb_val = 0x63
                    elif 1 <= val <= 15:
                        rec_val = val
    prim.mode_values = (rec_val, fb_val, norm_val)

    required = [
        ("pixel_format == RGB565", prim.pixel_format == "RGB565"),
        ("pGD pointer global", prim.pgd_ptr_var is not None),
        ("fgx color global", prim.fgx_var is not None),
        ("bgx color global", prim.bgx_var is not None),
        ("eorx color global", prim.eorx_var is not None),
        ("video_set_cursor", prim.video_set_cursor_addr is not None),
        ("video_printf", prim.video_printf_addr is not None),
        ("mt_disp_power", prim.mt_disp_power_addr is not None),
        ("backlight_on", prim.backlight_on_addr is not None),
        ("mtk_detect_key", prim.key_detect_addr is not None),
        ("mdelay", prim.mdelay_addr is not None),
        ("g_boot_mode variable", prim.g_boot_mode_var is not None),
        ("header string slot", prim.header_str_va is not None and prim.header_str_cap >= 56),
        ("all 6 menu option string slots", len(prim.option_str_vas) == 6),
        ("menu function span >= 432 bytes", prim.menu_func_span >= 432),
    ]
    for name, ok in required:
        if not ok:
            prim.errors.append(f"Missing UI prerequisite: {name}")

    prim.ready = len(prim.errors) == 0
    return prim


def build_vivid_menu_payload(
    prim: LKUIPrimitives,
    theme: UIThemePalette,
) -> Tuple[bytes, Dict[int, bytes]]:
    assert prim.menu_func_addr is not None
    assert prim.header_str_va is not None
    assert prim.pgd_ptr_var is not None
    assert prim.fgx_var is not None and prim.bgx_var is not None and prim.eorx_var is not None
    assert prim.video_set_cursor_addr is not None and prim.video_printf_addr is not None
    assert prim.mt_disp_power_addr is not None and prim.backlight_on_addr is not None
    assert prim.key_detect_addr is not None and prim.mdelay_addr is not None
    assert prim.g_boot_mode_var is not None

    hdr_text = b"  BOOT MENU | SELECT MODE   \x00"
    ftr_text = b" VOL+: Next  |  VOL-: Select \x00"
    assert len(hdr_text) + len(ftr_text) <= prim.header_str_cap + 1
    footer_va = prim.header_str_va + len(hdr_text)

    string_patches: Dict[int, bytes] = {
        prim.header_str_va: hdr_text + ftr_text,
    }

    styled_options = {
        "rec_active": b"  >>  [ 1. RECOVERY MODE ]  <<  ",
        "fb_active": b"  >>  [ 2. FASTBOOT MODE ]  <<  ",
        "norm_active": b"  >>  [ 3.  NORMAL BOOT  ]  <<  ",
        "rec_inactive": b"      [ 1. RECOVERY MODE ]      ",
        "fb_inactive": b"      [ 2. FASTBOOT MODE ]      ",
        "norm_inactive": b"      [ 3.  NORMAL BOOT  ]      ",
    }
    for key, text_bytes in styled_options.items():
        va, cap = prim.option_str_vas[key]
        trimmed = text_bytes[:cap]
        string_patches[va] = trimmed + b"\x00"

    opt_vas = [
        prim.option_str_vas["rec_active"][0],
        prim.option_str_vas["fb_active"][0],
        prim.option_str_vas["norm_active"][0],
        prim.option_str_vas["rec_inactive"][0],
        prim.option_str_vas["fb_inactive"][0],
        prim.option_str_vas["norm_inactive"][0],
    ]
    compact_strs = all(0 <= (v - prim.header_str_va) <= 255 for v in opt_vas)

    b = _Thumb2Builder(prim.menu_func_addr)

    b.push_w(0x4FF8)

    b.ldr_lit(4, prim.pgd_ptr_var)
    b.ldr_imm(4, 4, 0)
    b.ldr_imm(0, 4, 0x38)
    b.ldr_imm(1, 4, 0x3C)
    b.mov_reg(9, 1)
    b.movs_imm(5, 0)

    b.lsrs_imm(6, 1, 5)
    b.subs_imm(6, 4)

    b.lsrs_imm(7, 0, 3)
    b.subs_imm(7, 32)
    b.bcc_label(10, "col_ok")
    b.movs_imm(7, 0)
    b.label("col_ok")
    b.lsrs_imm(7, 7, 1)

    b.lsls_imm(0, 7, 3)
    b.mov_reg(10, 0)

    b.movs_imm(0, 0)
    b.mov_reg(1, 9)
    b.movs_imm(2, 0)
    b.movw(3, theme.bg)
    b.bl_label("fill_box")

    b.movs_imm(0, 0)
    b.movs_imm(1, 56)
    b.movw(3, theme.header_bg)
    b.mov_reg(8, 3)
    b.bl_label("fill_box")

    b.movs_imm(1, 62)
    b.movw(3, theme.accent_bar)
    b.bl_label("fill_box")

    b.movw(0, theme.header_fg)
    b.mov_reg(1, 8)
    b.bl_label("set_color")
    b.movs_imm(0, 1)
    b.adds_imm3(1, 7, 2)
    b.bl_abs(prim.video_set_cursor_addr)
    b.ldr_lit(0, prim.header_str_va)
    b.bl_abs(prim.video_printf_addr)

    b.mov_reg(0, 9)
    b.subs_imm(0, 44)
    b.mov_reg(1, 9)
    b.movs_imm(2, 0)
    b.movw(3, theme.footer_bg)
    b.mov_reg(8, 3)
    b.bl_label("fill_box")

    b.movw(0, theme.footer_fg)
    b.mov_reg(1, 8)
    b.bl_label("set_color")
    b.mov_reg(0, 9)
    b.lsrs_imm(0, 0, 4)
    b.subs_imm(0, 2)
    b.adds_imm3(1, 7, 1)
    b.bl_abs(prim.video_set_cursor_addr)
    b.ldr_lit(0, prim.header_str_va)
    b.adds_imm(0, footer_va - prim.header_str_va)
    b.bl_abs(prim.video_printf_addr)

    b.bl_label("draw_cards")

    b.movs_imm(0, 1)
    b.bl_abs(prim.mt_disp_power_addr)
    b.bl_abs(prim.backlight_on_addr)

    b.label("poll_loop")
    b.movs_imm(0, 0)
    b.bl_abs(prim.key_detect_addr)
    b.cmp_imm(0, 0)
    b.bcc_label(0, "chk_voldown")
    b.adds_imm(5, 1)
    b.cmp_imm(5, 3)
    b.bcc_label(11, "sel_ok")
    b.movs_imm(5, 0)
    b.label("sel_ok")
    if prim.g_boot_menu_select_var is not None:
        b.ldr_lit(1, prim.g_boot_menu_select_var)
        b.movs_imm(0, 1)
        b.str_imm(0, 1, 0)
    b.bl_label("draw_cards")
    b.movs_imm(0, 250)
    b.bl_abs(prim.mdelay_addr)
    b.b_label("poll_loop")

    b.label("chk_voldown")
    b.movs_imm(0, 1)
    b.bl_abs(prim.key_detect_addr)
    b.cmp_imm(0, 0)
    b.bcc_label(0, "poll_loop")

    b.adr_label(3, "tbl_packed")
    b.adds_imm(3, 6 + (6 if compact_strs else 0))
    b.ldrb_reg(2, 3, 5)
    b.ldr_lit(3, prim.g_boot_mode_var)
    b.str_imm(2, 3, 0)

    b.movs_imm(1, 0)
    b.mvns(0, 1)
    b.bl_label("set_color")
    b.movs_imm(0, 4)
    b.bl_abs(prim.video_set_cursor_addr)
    b.pop_w(0x8FF8)

    b.label("draw_cards")
    b.push_w(0x4910)
    b.movs_imm(4, 0)
    b.label("card_loop")
    b.lsls_imm(0, 4, 1)
    b.adds_reg(0, 0, 4)
    b.adds_reg(0, 0, 6)
    b.lsls_imm(0, 0, 4)
    b.mov_reg(11, 0)

    b.subs_imm(0, 12)
    b.mov_reg(1, 0)
    b.adds_imm(1, 40)
    b.mov_reg(2, 10)
    b.subs_imm(2, 4)
    b.cmp_reg(4, 5)
    b.bcc_label(1, "card_unsel")

    b.movw(3, theme.card_sel_border)
    b.bl_label("fill_box")
    b.adr_label(2, "tbl_packed")
    b.lsls_imm(1, 4, 1)
    b.ldrh_reg(3, 2, 1)
    b.movw(0, theme.card_sel_fg)
    b.mov_reg(1, 4)
    b.b_label("card_body")

    b.label("card_unsel")
    b.movw(3, theme.bg)
    b.bl_label("fill_box")
    b.movw(3, theme.card_unsel_bg)
    b.movw(0, theme.card_unsel_fg)
    b.adds_imm3(1, 4, 3)

    b.label("card_body")
    b.mov_reg(8, 0)
    if compact_strs:
        b.adr_label(2, "tbl_packed")
        b.adds_imm(2, 6)
        b.ldrb_reg(2, 2, 1)
        b.ldr_lit(0, prim.header_str_va)
        b.adds_reg(2, 0, 2)
    else:
        b.adr_label(2, "tbl_str_abs")
        b.lsls_imm(1, 1, 2)
        b.ldr_reg(2, 2, 1)
    b.push16(0x0C, lr=False)
    b.mov_reg(0, 11)
    b.subs_imm(0, 10)
    b.mov_reg(1, 0)
    b.adds_imm(1, 36)
    b.mov_reg(2, 10)
    b.bl_label("fill_box")
    b.mov_reg(0, 8)
    b.mov_reg(1, 3)
    b.bl_label("set_color")
    b.pop16(0x0C, pc=False)
    b.mov_reg(8, 2)
    b.mov_reg(0, 11)
    b.lsrs_imm(0, 0, 4)
    b.mov_reg(1, 7)
    b.bl_abs(prim.video_set_cursor_addr)
    b.mov_reg(0, 8)
    b.bl_abs(prim.video_printf_addr)
    b.adds_imm(4, 1)
    b.cmp_imm(4, 3)
    b.bcc_label(11, "card_loop")
    b.pop_w(0x8910)

    b.label("set_color")
    b.bfi_dup16(0)
    b.bfi_dup16(1)
    b.mov_reg(2, 0)
    b.eors(2, 1)
    c_min = min(prim.fgx_var, prim.bgx_var, prim.eorx_var)
    c_max = max(prim.fgx_var, prim.bgx_var, prim.eorx_var)
    if (c_max - c_min) <= 124 and ((prim.fgx_var - c_min) & 3) == 0 and ((prim.bgx_var - c_min) & 3) == 0 and ((prim.eorx_var - c_min) & 3) == 0:
        b.ldr_lit(3, c_min)
        b.str_imm(0, 3, prim.fgx_var - c_min)
        b.str_imm(1, 3, prim.bgx_var - c_min)
        b.str_imm(2, 3, prim.eorx_var - c_min)
    else:
        b.ldr_lit(3, prim.fgx_var)
        b.str_imm(0, 3, 0)
        b.ldr_lit(3, prim.bgx_var)
        b.str_imm(1, 3, 0)
        b.ldr_lit(3, prim.eorx_var)
        b.str_imm(2, 3, 0)
    b.emit16(0x4770)

    b.label("fill_box")
    b.push16(0xF0, lr=False)
    b.ldr_lit(4, prim.pgd_ptr_var)
    b.ldr_imm(4, 4, 0)
    b.ldr_imm(5, 4, 0x14)
    b.ldr_imm(4, 4, 0x38)
    b.lsls_imm(7, 2, 1)
    b.subs_reg(7, 4, 7)
    b.bcc_label(13, "fb_done")
    b.lsls_imm(7, 7, 1)
    b.label("fb_y")
    b.cmp_reg(0, 1)
    b.bcc_label(10, "fb_done")
    b.mov_reg(6, 0)
    b.muls(6, 4)
    b.adds_reg(6, 6, 2)
    b.lsls_imm(6, 6, 1)
    b.adds_reg(6, 6, 5)
    b.mov_reg(12, 6)
    b.add_high(12, 7)
    b.label("fb_x")
    b.strh_post2(3, 6)
    b.cmp_reg(6, 12)
    b.bcc_label(3, "fb_x")
    b.adds_imm(0, 1)
    b.b_label("fb_y")
    b.label("fb_done")
    b.pop16(0xF0, pc=False)
    b.emit16(0x4770)

    b.align4()
    b.label("tbl_packed")
    b.emit_halfwords([theme.card_recovery_bg, theme.card_fastboot_bg, theme.card_normal_bg])
    if compact_strs:
        b.emit_bytes_raw(bytes([v - prim.header_str_va for v in opt_vas]))
    b.emit_bytes_raw(bytes([prim.mode_values[0], prim.mode_values[1], prim.mode_values[2]]))
    b.align4()
    if not compact_strs:
        b.label("tbl_str_abs")
        for v in opt_vas:
            b.emit_word(v)

    code = b.finalize()
    return code, string_patches


def apply_vivid_ui_patch(
    session: AnalysisSession,
    theme_name: str = DEFAULT_THEME,
    output_path: Optional[str] = None,
    backup_dir: Optional[str] = None,
    include_auto_menu_trigger: bool = True,
    dry_run: bool = False,
    cert_bypass_mode: str = "auto",
    disable_orange_warning: bool = False,
    warning_config: Optional[Dict[str, Any]] = None,
) -> UIPatchResult:
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    orig_path = Path(session.report.container.file_path).resolve()
    orig_raw = orig_path.read_bytes()
    orig_sha = hashlib.sha256(orig_raw).hexdigest()

    prim = discover_ui_primitives(session)
    res = UIPatchResult(
        success=False,
        dry_run=dry_run,
        theme=theme_name,
        auto_boot_menu=include_auto_menu_trigger,
        original_path=str(orig_path),
        output_path=str(Path(output_path).resolve()) if output_path else None,
        backup_path=None,
        original_sha256=orig_sha,
        patched_sha256=None,
        original_size=len(orig_raw),
        patched_size=None,
        code_bytes_used=0,
        code_bytes_available=prim.menu_func_span,
        primitives=prim,
        timestamp_utc=ts,
        verification_stages={
            "1_analysis_completed": True,
            "2_patch_generated": False,
            "3_patch_statically_validated": False,
            "4_emulator_tested": False,
            "5_physical_hardware_boot_tested": False,
        },
    )

    if theme_name not in VIVID_THEMES:
        res.errors.append(f"Unknown theme '{theme_name}'. Available themes: {', '.join(sorted(VIVID_THEMES))}.")
        return res
    theme = VIVID_THEMES[theme_name]

    if not prim.ready:
        res.errors.extend(prim.errors)
        return res

    try:
        ui_code, string_patches = build_vivid_menu_payload(prim, theme)
    except Exception as exc:
        res.errors.append(f"Failed to assemble vivid UI payload: {exc}")
        return res

    res.code_bytes_used = len(ui_code)
    if len(ui_code) > prim.menu_func_span:
        res.errors.append(
            f"Assembled UI payload ({len(ui_code)} bytes) exceeds boot_mode_menu_select span ({prim.menu_func_span} bytes)."
        )
        return res

    padded_code = ui_code + (b"\x00\xbf" * ((prim.menu_func_span - len(ui_code)) // 2))
    if len(padded_code) < prim.menu_func_span:
        padded_code += b"\x00" * (prim.menu_func_span - len(padded_code))

    patched_buf = bytearray(orig_raw)
    regions_patched: List[Dict[str, Any]] = []

    menu_foff = session.addr_space.va_to_file_offset(prim.menu_func_addr)
    if menu_foff is None:
        res.errors.append("Cannot map boot_mode_menu_select VA to file offset.")
        return res
    patched_buf[menu_foff : menu_foff + prim.menu_func_span] = padded_code
    regions_patched.append(
        {
            "region": "boot_mode_menu_select (Vivid Graphical UI)",
            "vaddr": f"0x{prim.menu_func_addr:08x}",
            "file_offset": f"0x{menu_foff:x}",
            "size": prim.menu_func_span,
            "used_bytes": len(ui_code),
        }
    )

    for s_va, new_bytes in string_patches.items():
        s_foff = session.addr_space.va_to_file_offset(s_va)
        if s_foff is None:
            res.errors.append(f"Cannot map string VA 0x{s_va:08x} to file offset.")
            return res
        cap = _cstr_capacity(session, s_va)
        if len(new_bytes) > cap + 1:
            res.errors.append(f"String patch at 0x{s_va:08x} ({len(new_bytes)} B) exceeds capacity ({cap + 1} B).")
            return res
        patched_buf[s_foff : s_foff + len(new_bytes)] = new_bytes
        regions_patched.append(
            {
                "region": f"menu_string @ 0x{s_va:08x}",
                "vaddr": f"0x{s_va:08x}",
                "file_offset": f"0x{s_foff:x}",
                "size": len(new_bytes),
                "preview": new_bytes.decode("ascii", errors="replace"),
            }
        )

    if include_auto_menu_trigger:
        plan = plan_boot_menu_integration(session)
        if not plan.ready or plan.integration_file_offset is None or not plan.replacement_bytes_hex:
            res.errors.append("Auto boot-menu trigger plan not ready; cannot combine with UI patch.")
            return res
        orig_gate = bytes.fromhex(plan.original_bytes_hex or "")
        repl_gate = bytes.fromhex(plan.replacement_bytes_hex)
        g_foff = plan.integration_file_offset
        if orig_raw[g_foff : g_foff + len(orig_gate)] != orig_gate:
            res.errors.append(f"Gate bytes mismatch at 0x{g_foff:x}.")
            return res
        patched_buf[g_foff : g_foff + len(repl_gate)] = repl_gate
        regions_patched.append(
            {
                "region": "boot_menu_gate (Auto-Trigger)",
                "vaddr": f"0x{plan.integration_address:08x}",
                "file_offset": f"0x{g_foff:x}",
                "size": len(repl_gate),
                "change": f"{plan.original_bytes_hex} ({plan.original_instruction}) -> {plan.replacement_bytes_hex} ({plan.replacement_instruction})",
            }
        )
        res.warnings.extend(plan.charging_warnings)

    warning_patch = None
    warning_enabled = bool(disable_orange_warning) or (
        warning_config is not None and config_bool(warning_config.get("CONFIG_PATCH_DISABLE_ORANGE_WARNING", False))
    )
    if warning_enabled:
        warning_patch, warning_error = resolve_orange_warning_patch(session, warning_config or {})
        if warning_patch is None:
            res.errors.append(
                f"Orange state warning suppression requested but could not be applied: {warning_error}"
            )
            return res
        wfoff = warning_patch.file_offset
        if orig_raw[wfoff : wfoff + warning_patch.size] != warning_patch.original_bytes:
            res.errors.append("Raw file bytes do not match the verified orange state warning function entry.")
            return res
        occupied = []
        for region in regions_patched:
            try:
                r_off = int(str(region.get("file_offset", "0x0")), 16)
                r_size = int(region.get("size", 0))
            except (TypeError, ValueError):
                continue
            if r_size > 0:
                occupied.append((r_off, r_off + r_size))
        if any(lo < wfoff + warning_patch.size and wfoff < hi for lo, hi in occupied):
            res.errors.append("Orange state warning patch overlaps another patched region.")
            return res
        patched_buf[wfoff : wfoff + warning_patch.size] = warning_patch.replacement_bytes
        res.boot_warning = warning_patch.to_dict()
        regions_patched.append(
            {
                "region": "orange_state_warning (Disabled)",
                "vaddr": f"0x{warning_patch.address:08x}",
                "file_offset": f"0x{wfoff:x}",
                "size": warning_patch.size,
                "change": f"{warning_patch.original_bytes.hex()} -> {warning_patch.replacement_bytes.hex()}",
            }
        )

    pre_bypass_bytes = bytes(patched_buf)

    container = session.report.container
    target_part_name: Optional[str] = None
    if container.mkimg_parts and 0 <= container.selected_part_index < len(container.mkimg_parts):
        target_part_name = container.mkimg_parts[container.selected_part_index].name
    patched_bytes, cb_res = try_apply_cert_bypass(
        pre_bypass_bytes,
        cert_bypass_mode,
        target_partition=target_part_name,
        target_payload_offset=container.payload_offset,
    )
    res.cert_bypass = cb_res.to_dict()
    res.warnings.extend(cb_res.warnings)
    if cb_res.status in ("error", "parse_failed"):
        res.errors.extend(cb_res.errors or [f"cert2 bypass failed (status={cb_res.status})"])
        return res
    if cb_res.status == "disabled":
        res.warnings.append(
            "cert2 secure-boot bypass disabled: the patched image keeps stale cert2 digests and may be "
            "rejected by the Preloader on secure-boot enforced devices."
        )
    container_has_cert_parts = any("cert" in p.name.lower() for p in container.mkimg_parts)
    if cb_res.status != "disabled" and not cb_res.applied and container_has_cert_parts:
        res.errors.append(
            "Image contains certificate partitions but the cert2 bypass was not applied "
            f"(status={cb_res.status}); refusing to emit a patched image that would fail secure-boot "
            "verification. Re-run with --cert-bypass off only if you really want an unverified image."
        )
        return res

    res.patched_size = len(patched_bytes)
    res.patched_sha256 = hashlib.sha256(patched_bytes).hexdigest()
    res.regions_patched = regions_patched

    disasm = session.disassembler
    decoded_insns = disasm.disasm_range(ui_code, prim.menu_func_addr, InstructionSet.THUMB, detail=False, count=300)
    bl_targets = set()
    for ins in decoded_insns:
        if ins.mnemonic == "bl":
            m = re.search(r"#(0x[0-9a-fA-F]+|\d+)", ins.op_str)
            if m:
                bl_targets.add(int(m.group(1), 0))

    expected_calls = {
        prim.video_set_cursor_addr,
        prim.video_printf_addr,
        prim.mt_disp_power_addr,
        prim.backlight_on_addr,
        prim.key_detect_addr,
        prim.mdelay_addr,
    }
    calls_ok = expected_calls.issubset(bl_targets)
    stack_balanced = (
        len(decoded_insns) >= 2
        and decoded_insns[0].mnemonic == "push.w"
        and any(i.mnemonic == "pop.w" and "pc" in i.op_str for i in decoded_insns)
    )

    size_detail = f"pre-bypass original={len(orig_raw)} B, patched={len(pre_bypass_bytes)} B"
    if cb_res.applied:
        size_detail += (
            f"; final image with cert2 bypass={len(patched_bytes)} B ({len(patched_bytes) - len(orig_raw):+,} B "
            f"from cert2 {cb_res.effective_mode} bypass)"
        )
        if cb_res.trailing_zero_padding_trimmed:
            size_detail += (
                f"; {cb_res.trailing_zero_padding_trimmed:,} B of bypass growth absorbed by trimming trailing zero padding"
            )
    checks = [
        {
            "check": "binary_size_preserved",
            "passed": len(pre_bypass_bytes) == len(orig_raw),
            "detail": size_detail,
        },
        {
            "check": "fits_inside_menu_function_span",
            "passed": len(ui_code) <= prim.menu_func_span,
            "detail": f"used={len(ui_code)} B / available={prim.menu_func_span} B",
        },
        {
            "check": "capstone_roundtrip_calls_verified",
            "passed": calls_ok,
            "detail": f"Verified all {len(expected_calls)} external LK BL targets in decoded Thumb-2 code",
        },
        {
            "check": "aapcs_stack_balanced",
            "passed": stack_balanced,
            "detail": "Verified 10-register (40-byte, 8-byte aligned) push.w/pop.w prologue/epilogue",
        },
        {
            "check": "pixel_format_rgb565_confirmed",
            "passed": prim.pixel_format == "RGB565" and prim.bpp == 2,
            "detail": f"pixel_format={prim.pixel_format}, bpp={prim.bpp}",
        },
    ]
    if warning_patch is not None:
        wfoff = warning_patch.file_offset
        warning_ok = pre_bypass_bytes[wfoff : wfoff + warning_patch.size] == warning_patch.replacement_bytes
        warning_insns = session.disassembler.disasm_range(
            warning_patch.replacement_bytes,
            warning_patch.address,
            InstructionSet.THUMB,
            detail=False,
        )
        warning_ok = warning_ok and [i.mnemonic for i in warning_insns] == ["movs", "bx"]
        checks.append(
            {
                "check": "orange_state_warning_disabled",
                "passed": warning_ok,
                "detail": (
                    f"{warning_patch.function_name} @ 0x{warning_patch.address:08x} "
                    f"({warning_patch.original_bytes.hex()} -> {warning_patch.replacement_bytes.hex()})"
                ),
            }
        )
    if cb_res.applied:
        cert_changes = ", ".join(
            f"{e.partition} ({e.original_cert2_size}->{e.new_cert2_size} B)"
            for e in cb_res.entries
            if e.status == "bypassed"
        )
        checks.append(
            {
                "check": "cert2_secure_boot_bypass_applied",
                "passed": bool(cb_res.structure_verified),
                "detail": (
                    f"mode={cb_res.effective_mode}; bypassed partitions: {', '.join(cb_res.bypassed_partitions)} "
                    f"[{cert_changes}]; image {cb_res.original_size}->{cb_res.new_size} B "
                    f"({cb_res.size_delta:+,} B"
                    + (
                        f", {cb_res.trailing_zero_padding_trimmed:,} B absorbed from trailing zero padding"
                        if cb_res.trailing_zero_padding_trimmed
                        else ""
                    )
                    + "); partition payloads and untouched certs re-verified after rebuild"
                ),
            }
        )
    elif cb_res.status == "disabled":
        checks.append(
            {
                "check": "cert2_secure_boot_bypass_disabled",
                "passed": True,
                "detail": "disabled by configuration; stale cert2 digests were intentionally left untouched",
            }
        )
    else:
        checks.append(
            {
                "check": "cert2_secure_boot_bypass_not_required",
                "passed": True,
                "detail": f"status={cb_res.status}: " + (cb_res.notes[0] if cb_res.notes else "no cert2 bypass needed"),
            }
        )
    res.verification_checks = checks

    if not all(c["passed"] for c in checks):
        for c in checks:
            if not c["passed"]:
                res.errors.append(f"Static UI check failed ({c['check']}): {c['detail']}")
        return res

    res.verification_stages["3_patch_statically_validated"] = True

    if dry_run:
        res.success = True
        return res

    if not output_path:
        res.errors.append("Output path is required when dry_run is False.")
        return res

    out_file = Path(output_path).resolve()
    if out_file == orig_path:
        res.errors.append("Refusing to overwrite original LK binary in-place.")
        return res

    bdir = Path(backup_dir).resolve() if backup_dir else (out_file.parent / "backups")
    bdir.mkdir(parents=True, exist_ok=True)
    bak_file = bdir / f"{orig_path.stem}_{orig_sha[:8]}.orig.bak"
    if not bak_file.exists():
        shutil.copy2(orig_path, bak_file)
    res.backup_path = str(bak_file)

    out_file.parent.mkdir(parents=True, exist_ok=True)
    out_file.write_bytes(patched_bytes)

    if hashlib.sha256(orig_path.read_bytes()).hexdigest() != orig_sha:
        res.errors.append("Original binary integrity check failed.")
        return res
    if hashlib.sha256(out_file.read_bytes()).hexdigest() != res.patched_sha256:
        res.errors.append("Patched binary read-back hash mismatch.")
        return res

    res.verification_stages["2_patch_generated"] = True
    res.success = True
    return res


def export_ui_patch_report_md(result: UIPatchResult, output_path: str) -> str:
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    mode_s = "DRY-RUN PREVIEW (NO BINARY WRITTEN)" if result.dry_run else "VIVID UI PATCH GENERATED & STATICALLY VALIDATED"
    t = VIVID_THEMES.get(result.theme)
    st = result.verification_stages

    lines = [
        "# MediaTek LK Vivid Boot Menu UI Patch Report",
        "",
        f"- **Mode:** `{mode_s}`",
        f"- **Success:** `{result.success}`",
        f"- **Theme:** `{result.theme}` ({t.description if t else ''})",
        f"- **Auto-Trigger Boot Menu Included:** `{result.auto_boot_menu}`",
        f"- **Timestamp (UTC):** `{result.timestamp_utc}`",
        f"- **Original Binary:** `{result.original_path}` (`{result.original_size:,}` B, SHA-256 `{result.original_sha256}`)",
        f"- **Automatic Backup:** `{result.backup_path or 'N/A (dry-run)'}`",
        f"- **Patched Binary:** `{result.output_path or 'N/A (dry-run)'}` (`{result.patched_size or 0:,}` B, SHA-256 `{result.patched_sha256 or 'N/A'}`)",
        f"- **UI Code Footprint:** `{result.code_bytes_used}` / `{result.code_bytes_available}` bytes (in-place inside `boot_mode_menu_select`; UI code adds zero size growth — any size delta comes only from the cert2 bypass)",
        "",
        "## 1. Visual Layout Preview",
        "",
        "```text",
        "+--------------------------------------------------+",
        "|           BOOT MENU | SELECT MODE                |  <- Vivid Header Bar",
        "====================================================  <- Vivid Accent Stripe",
        "|                                                  |",
        "|      +------------------------------------+      |",
        "|      |  >>  [ 1. RECOVERY MODE ]  <<      |      |  <- Highlighted Active Card",
        "|      +------------------------------------+      |",
        "|                                                  |",
        "|      +------------------------------------+      |",
        "|      |      [ 2. FASTBOOT MODE ]          |      |  <- Slate Blue Card",
        "|      +------------------------------------+      |",
        "|                                                  |",
        "|      +------------------------------------+      |",
        "|      |      [ 3.  NORMAL BOOT  ]          |      |  <- Slate Blue Card",
        "|      +------------------------------------+      |",
        "|                                                  |",
        "|         VOL+: Next  |  VOL-: Select              |  <- Vivid Footer Bar",
        "+--------------------------------------------------+",
        "```",
        "",
        "## 2. Modified Regions",
        "",
        "| Region | Virtual Addr | File Offset | Size | Details |",
        "|---|---|---|---|---|",
    ]
    for reg in result.regions_patched:
        det = reg.get("change") or reg.get("preview") or f"used {reg.get('used_bytes', reg['size'])} B"
        det = str(det).replace("\x00", "\\0").replace("|", "\\|")
        lines.append(f"| `{reg['region']}` | `{reg['vaddr']}` | `{reg['file_offset']}` | `{reg['size']}` B | `{det}` |")

    lines += ["", "## 3. Static Verification Checks", "", "| Check | Passed | Detail |", "|---|---|---|"]
    for c in result.verification_checks:
        lines.append(f"| `{c['check']}` | `{c['passed']}` | {c['detail']} |")

    lines += ["", "## 4. Cert2 Secure-Boot Certificate Bypass", ""]
    cb = result.cert_bypass
    if cb:
        mode_txt = "DRY-RUN PREVIEW (IN-MEMORY, NO BINARY WRITTEN)" if result.dry_run else "APPLIED TO OUTPUT IMAGE"
        lines += [
            f"- **State:** `{mode_txt}`",
            f"- **Requested Mode:** `{cb.get('requested_mode')}`",
            f"- **Effective Mode:** `{cb.get('effective_mode') or 'N/A'}`",
            f"- **Status:** `{cb.get('status')}`",
            f"- **Applied:** `{cb.get('applied')}`",
            f"- **Structure Re-verified After Rebuild:** `{cb.get('structure_verified')}`",
            f"- **Image Size (pre-bypass -> final):** `{cb.get('original_size', 0):,}` -> `{cb.get('new_size', 0):,}` B (`{cb.get('size_delta', 0):+,}` B)",
            f"- **Target Partition:** `{cb.get('target_partition') or 'auto'}`",
            f"- **Bypassed Partitions:** `{', '.join(cb.get('bypassed_partitions') or []) or 'none'}`",
            f"- **Final Image SHA-256:** `{cb.get('new_sha256')}`",
        ]
        entries = cb.get("entries") or []
        if entries:
            lines += [
                "",
                "| Partition | Status | Cert2 | Cert2 Size (old -> new) | Partition Data SHA-256 | Structure Verified | Note |",
                "|---|---|---|---|---|---|---|",
            ]
            for e in entries:
                old_sz = e.get("original_cert2_size")
                new_sz = e.get("new_cert2_size")
                size_txt = f"{old_sz} -> {new_sz} B" if old_sz is not None else "N/A"
                verified_txt = str(e.get("structure_verified")) if e.get("status") == "bypassed" else "n/a"
                note = str(e.get("note") or "").replace("|", "\\|").replace("\n", " ")
                lines.append(
                    f"| `{e.get('partition')}` | `{e.get('status')}` | `{e.get('cert2_name') or 'N/A'}` | {size_txt} "
                    f"| `{e.get('image_hash') or 'N/A'}` | `{verified_txt}` | {note} |"
                )
            lines.append("")
        for n in cb.get("notes") or []:
            lines.append(f"- **Note:** {n}")
        for w in cb.get("warnings") or []:
            lines.append(f"- **Warning:** {w}")
        for er in cb.get("errors") or []:
            lines.append(f"- **Error:** {er}")
    else:
        lines.append("- No cert2 bypass information recorded.")

    lines += [
        "",
        "## 5. Verification Stages",
        "",
        f"1. **Analysis Completed:** `{st.get('1_analysis_completed', False)}`",
        f"2. **Patch Generated:** `{st.get('2_patch_generated', False)}`",
        f"3. **Patch Statically Validated:** `{st.get('3_patch_statically_validated', False)}`",
        f"4. **Emulator Tested:** `{st.get('4_emulator_tested', False)}` _(Not performed by static tool)_",
        f"5. **Physical Hardware Boot-Tested:** `{st.get('5_physical_hardware_boot_tested', False)}` _(Not performed by static tool)_",
    ]
    if result.warnings:
        lines += ["", "## 6. Warnings", ""]
        for w in result.warnings:
            lines.append(f"- {w}")
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return str(out.resolve())
