from __future__ import annotations

import re
import struct
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Deque, Dict, List, Optional, Set, Tuple

from .arch import DisassemblerBackend
from .models import (
    AnalysisReport,
    BootModeVariableInfo,
    ConfidenceLevel,
    Evidence,
    InstructionSet,
    RegionKind,
)
from .regions import AddressSpace
from .themes import DEFAULT_THEME, SUNSET_ARCADE, UIThemePalette, VIVID_THEMES
from .thumb_builder import Thumb2Builder

MENU_AUTO_BOOT_SECONDS = 7
_BRANCH_TARGET_RE = re.compile(r"#(0x[0-9a-fA-F]+|\d+)$")
_IMM_RE = re.compile(r"^#(0x[0-9a-fA-F]+|\d+)$")
_LDR_PC_RE = re.compile(r"^(r\d+|ip|lr|sl|fp|sb),\s*\[pc(?:,\s*#(-?0x[0-9a-fA-F]+|-?\d+))?\]$")
_ADD_PC_RE = re.compile(r"^(r\d+),\s*pc$")
_MOV_REG_RE = re.compile(r"^(r\d+),\s*(r\d+)$")
_MEM_IMM_RE = re.compile(r"^(r\d+),\s*\[(r\d+|ip|sp)(?:,\s*#(-?0x[0-9a-fA-F]+|-?\d+))?\]!?$")
_MEM_IDX_RE = re.compile(r"^(r\d+),\s*\[(r\d+|ip|sp),\s*(r\d+)(?:,\s*lsl\s*#(\d+))?\]!?$")
_ALU_IMM_RE = re.compile(r"^(r\d+),\s*(r\d+|sp|pc),\s*#(-?0x[0-9a-fA-F]+|-?\d+)$")
_ALU_REG_RE = re.compile(r"^(r\d+),\s*(r\d+|sp|pc),\s*(r\d+)$")
_ALU_IMM8_RE = re.compile(r"^(r\d+),\s*#(-?0x[0-9a-fA-F]+|-?\d+)$")

_MODERN_MARKERS = (
    "oppo_boot_mode=%d",
    "load recovery image",
    "load boot image",
    "Kernel Enter Normal Boot",
    "reboot_meta_flag",
)


@dataclass
class ModernHookInfo:
    function_addr: int
    function_name: str
    site_addr: int
    original_bytes: bytes
    original_instruction: str
    target_addr: int = 0
    target_name: str = ""
    hook_kind: str = ""


@dataclass
class CodeCave:
    address: int
    file_offset: int
    size: int
    fill_byte: int
    region_name: str
    entry_offset: int = 0
    prefix_bytes: bytes = b""


@dataclass
class ModernTextMenuPrimitives:
    supported: bool = False
    hook: Optional[ModernHookInfo] = None
    boot_select_va: Optional[int] = None
    boot_select_name: Optional[str] = None
    boot_app_init_va: Optional[int] = None
    storage_loader_va: Optional[int] = None
    video_printf_addr: Optional[int] = None
    video_clear_addr: Optional[int] = None
    video_set_cursor_addr: Optional[int] = None
    backlight_on_addr: Optional[int] = None
    display_set_backlight_addr: Optional[int] = None
    wdt_restart_addr: Optional[int] = None
    wdt_disable_addr: Optional[int] = None
    wdt_mode_reg: Optional[int] = None
    mt_disp_update_addr: Optional[int] = None
    pgd_ptr_var: Optional[int] = None
    fgx_var: Optional[int] = None
    bgx_var: Optional[int] = None
    eorx_var: Optional[int] = None
    pixel_format: str = "UNKNOWN"
    bpp: int = 0
    cursor_is_pixel_xy: bool = False
    cursor_is_row_col: bool = False
    text_font_scale: int = 2
    key_detect_addr: Optional[int] = None
    key_struct_addr: Optional[int] = None
    key_up_offset: Optional[int] = None
    key_down_offset: Optional[int] = None
    key_power_offset: Optional[int] = None
    delay_ms_addr: Optional[int] = None
    g_boot_mode_addr: Optional[int] = None
    fastboot_value: int = 0x63
    recovery_value: int = 2
    normal_value: int = 0
    fb_direct_text: bool = False
    font_table_addr: Optional[int] = None
    keymask_addr: Optional[int] = None
    keymask_up_bit: Optional[int] = None
    keymask_down_bit: Optional[int] = None
    keymask_power_bit: Optional[int] = None
    wrapper_call_addr: Optional[int] = None
    display_backlight_level: int = 0x0FFF
    errors: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)

    @property
    def vivid_ui_ready(self) -> bool:
        base_ok = (
            self.supported
            and self.pixel_format in ("ARGB8888", "XRGB8888")
            and self.bpp == 4
            and self.pgd_ptr_var is not None
        )
        if not base_ok:
            return False
        if self.fb_direct_text:
            return self.font_table_addr is not None and self.keymask_addr is not None
        return self.fgx_var is not None and self.bgx_var is not None and self.eorx_var is not None

    def to_dict(self) -> Dict[str, Any]:
        def _h(v: Optional[int]) -> Optional[str]:
            return f"0x{v:08x}" if v is not None else None

        return {
            "supported": self.supported,
            "vivid_ui_ready": self.vivid_ui_ready,
            "boot_select": _h(self.boot_select_va),
            "boot_app_init": _h(self.boot_app_init_va),
            "storage_loader": _h(self.storage_loader_va),
            "hook_site": _h(self.hook.site_addr if self.hook else None),
            "hook_kind": self.hook.hook_kind if self.hook else None,
            "video_printf": _h(self.video_printf_addr),
            "video_clear": _h(self.video_clear_addr),
            "video_set_cursor": _h(self.video_set_cursor_addr),
            "mt_disp_update": _h(self.mt_disp_update_addr),
            "pixel_format": self.pixel_format,
            "bpp": self.bpp,
            "cursor_is_pixel_xy": self.cursor_is_pixel_xy,
            "cursor_is_row_col": self.cursor_is_row_col,
            "text_font_scale": self.text_font_scale,
            "pgd_ptr": _h(self.pgd_ptr_var),
            "fgx": _h(self.fgx_var),
            "bgx": _h(self.bgx_var),
            "eorx": _h(self.eorx_var),
            "backlight_on": _h(self.backlight_on_addr),
            "display_set_backlight": _h(self.display_set_backlight_addr),
            "wdt_restart": _h(self.wdt_restart_addr),
            "wdt_disable": _h(self.wdt_disable_addr),
            "wdt_mode_reg": _h(self.wdt_mode_reg),
            "key_detect": _h(self.key_detect_addr),
            "key_struct": _h(self.key_struct_addr),
            "key_up_offset": self.key_up_offset,
            "key_down_offset": self.key_down_offset,
            "key_power_offset": self.key_power_offset,
            "delay_ms": _h(self.delay_ms_addr),
            "g_boot_mode": _h(self.g_boot_mode_addr),
            "fb_direct_text": self.fb_direct_text,
            "font_table": _h(self.font_table_addr),
            "keymask": _h(self.keymask_addr),
            "keymask_up_bit": self.keymask_up_bit,
            "keymask_down_bit": self.keymask_down_bit,
            "keymask_power_bit": self.keymask_power_bit,
            "wrapper_call": _h(self.wrapper_call_addr),
            "mode_values": {
                "normal": self.normal_value,
                "recovery": self.recovery_value,
                "fastboot": self.fastboot_value,
            },
            "errors": self.errors,
            "notes": self.notes,
        }


@dataclass
class _MemOp:
    ins_addr: int
    mnemonic: str
    op_str: str
    kind: str
    size: int
    addr: int
    value: Optional[int]
    base_reg: str
    base_value: int
    offset: int
    src_reg: Optional[str] = None


def _parse_num(text: str) -> Optional[int]:
    s = text.strip().lstrip("#")
    try:
        return int(s, 0)
    except ValueError:
        return None


def _branch_target(op_str: str) -> Optional[int]:
    m = _BRANCH_TARGET_RE.search(op_str)
    if not m:
        return None
    try:
        return int(m.group(1), 0)
    except ValueError:
        return None


def decode_cfg_function(
    fn_va: int,
    report: AnalysisReport,
    addr_space: AddressSpace,
    disasm: DisassemblerBackend,
) -> List[Any]:
    fn = report.functions.get(fn_va)
    if fn is None:
        return []
    start = fn.address
    end = fn.end_address
    queue: Deque[int] = deque([start])
    blocks: Set[int] = set()
    decoded: Dict[int, Any] = {}
    is_thumb = fn.isa == InstructionSet.THUMB

    while queue:
        block_start = queue.popleft()
        if block_start in blocks or block_start < start or block_start >= end:
            continue
        blocks.add(block_start)
        cur = block_start
        while cur < end and cur not in decoded:
            raw = addr_space.read_bytes(cur, 4)
            if not raw:
                break
            insns = list(disasm.disasm_range(raw, cur, fn.isa, detail=False, count=1))
            if not insns:
                break
            ins = insns[0]
            mn = ins.mnemonic
            op = ins.op_str
            nxt = cur + ins.size
            if mn in ("bl", "blx"):
                decoded[cur] = ins
                cur = nxt
                continue
            if mn in ("cbz", "cbnz"):
                tgt = _branch_target(op)
                if tgt is not None and start <= tgt < end and tgt not in decoded:
                    queue.append(tgt)
                decoded[cur] = ins
                cur = nxt
                continue
            if mn in ("tbb", "tbh"):
                decoded[cur] = ins
                break
            if mn.startswith("b") and not mn.startswith(("bic", "bfi", "bfc")):
                cond = mn not in ("b", "b.w")
                tgt = _branch_target(op)
                decoded[cur] = ins
                if tgt is not None and start <= tgt < end and tgt not in decoded:
                    queue.append(tgt)
                if cond:
                    cur = nxt
                    continue
                break
            decoded[cur] = ins
            if (
                mn in ("bx", "bx.w")
                or (mn in ("pop", "pop.w") and "pc" in op)
                or (mn in ("ldr", "ldr.w") and op.startswith("pc,"))
                or mn == "udf"
            ):
                break
            cur = nxt

    return [decoded[a] for a in sorted(decoded)]


def _read_sized(addr_space: AddressSpace, addr: int, size: int) -> Optional[int]:
    raw = addr_space.read_bytes(addr, size)
    if raw is None or len(raw) < size:
        return None
    if size == 1:
        return raw[0]
    if size == 2:
        return struct.unpack("<H", raw)[0]
    if size == 4:
        return struct.unpack("<I", raw)[0]
    return None


def _step_state(
    vals: Dict[str, int],
    ins: Any,
    addr_space: AddressSpace,
    is_thumb: bool,
    ops: Optional[List[_MemOp]],
) -> None:
    addr = ins.address
    mn = ins.mnemonic
    op = ins.op_str.strip()

    if mn in ("bl", "blx"):
        for r in ("r0", "r1", "r2", "r3", "r12", "lr"):
            vals.pop(r, None)
        return

    m = _LDR_PC_RE.match(op)
    if m and mn in ("ldr", "ldr.w", "ldrb", "ldrh", "ldrsh", "ldrsb", "ldrb.w", "ldrh.w", "ldrsh.w", "ldrsb.w"):
        imm = int(m.group(2), 0) if m.group(2) else 0
        pc_base = ((addr + 4) & ~3) + imm if is_thumb else (addr + 8) + imm
        val = addr_space.read_u32(pc_base)
        if val is not None:
            vals[m.group(1)] = val
        else:
            vals.pop(m.group(1), None)
        return

    if mn in ("add", "adds", "add.w") and _ADD_PC_RE.match(op):
        rd = op.split(",")[0].strip()
        if rd in vals:
            vals[rd] = (vals[rd] + addr + (4 if is_thumb else 8)) & 0xFFFFFFFF
        return

    if mn in ("mov", "movs", "mov.w"):
        mreg = _MOV_REG_RE.match(op)
        if mreg:
            d, src = mreg.group(1), mreg.group(2)
            if src in vals:
                vals[d] = vals[src]
            else:
                vals.pop(d, None)
            return
        mimm = _ALU_IMM8_RE.match(op)
        if mimm:
            v = _parse_num(mimm.group(2))
            if v is not None:
                vals[mimm.group(1)] = v & 0xFFFFFFFF
            else:
                vals.pop(mimm.group(1), None)
            return

    if mn == "movw" and "," in op:
        parts = [p.strip() for p in op.split(",")]
        v = _parse_num(parts[1]) if len(parts) == 2 else None
        if v is not None:
            d = parts[0]
            vals[d] = (vals.get(d, 0) & 0xFFFF0000) | (v & 0xFFFF)
        return

    if mn == "movt" and "," in op:
        parts = [p.strip() for p in op.split(",")]
        v = _parse_num(parts[1]) if len(parts) == 2 else None
        if v is not None:
            d = parts[0]
            vals[d] = ((v & 0xFFFF) << 16) | (vals.get(d, 0) & 0xFFFF)
        return

    if mn in ("ldr", "ldr.w", "ldrb", "ldrh", "ldrsh", "ldrsb", "ldrb.w", "ldrh.w", "ldrsh.w", "ldrsb.w"):
        m_imm = _MEM_IMM_RE.match(op)
        if m_imm:
            rt, rn = m_imm.group(1), m_imm.group(2)
            imm = int(m_imm.group(3), 0) if m_imm.group(3) else 0
            size = 1 if mn.startswith(("ldrb", "ldrsb")) else 2 if mn.startswith(("ldrh", "ldrsh")) else 4
            base_val = vals.get(rn)
            if base_val is not None:
                target = (base_val + imm) & 0xFFFFFFFF
                val = _read_sized(addr_space, target, size)
                if ops is not None:
                    ops.append(_MemOp(addr, mn, op, "read", size, target, val, rn, base_val, imm))
                if val is not None:
                    vals[rt] = val
                else:
                    vals.pop(rt, None)
            else:
                vals.pop(rt, None)
            return
        m_idx = _MEM_IDX_RE.match(op)
        if m_idx:
            rt, rn, rm = m_idx.group(1), m_idx.group(2), m_idx.group(3)
            shift = int(m_idx.group(4)) if m_idx.group(4) else 0
            base_val = vals.get(rn)
            idx_val = vals.get(rm)
            if base_val is not None and idx_val is not None:
                off = (idx_val << shift) & 0xFFFFFFFF
                target = (base_val + off) & 0xFFFFFFFF
                val = _read_sized(addr_space, target, 4)
                if ops is not None:
                    ops.append(_MemOp(addr, mn, op, "read", 4, target, val, rn, base_val, off))
                if val is not None:
                    vals[rt] = val
                else:
                    vals.pop(rt, None)
            else:
                vals.pop(rt, None)
            return

    if mn in ("str", "str.w", "strb", "strh", "strb.w", "strh.w"):
        m_imm = _MEM_IMM_RE.match(op)
        if m_imm:
            rt, rn = m_imm.group(1), m_imm.group(2)
            imm = int(m_imm.group(3), 0) if m_imm.group(3) else 0
            size = 1 if mn.startswith("strb") else 2 if mn.startswith("strh") else 4
            base_val = vals.get(rn)
            if base_val is not None and ops is not None:
                target = (base_val + imm) & 0xFFFFFFFF
                ops.append(
                    _MemOp(addr, mn, op, "write", size, target, vals.get(rt), rn, base_val, imm, src_reg=rt)
                )
            return
        m_idx = _MEM_IDX_RE.match(op)
        if m_idx:
            rt, rn, rm = m_idx.group(1), m_idx.group(2), m_idx.group(3)
            shift = int(m_idx.group(4)) if m_idx.group(4) else 0
            base_val = vals.get(rn)
            idx_val = vals.get(rm)
            if base_val is not None and idx_val is not None and ops is not None:
                off = (idx_val << shift) & 0xFFFFFFFF
                target = (base_val + off) & 0xFFFFFFFF
                ops.append(
                    _MemOp(addr, mn, op, "write", 4, target, vals.get(rt), rn, base_val, off, src_reg=rt)
                )
            return

    if mn in ("pop", "pop.w"):
        for r in re.findall(r"r\d+", op):
            vals.pop(r, None)
        return

    if mn.startswith(("b", "cb", "tb", "udf", "nop", "dmb", "dsb", "isb", "svc", "bkpt", "it")):
        return

    m_add_imm = _ALU_IMM_RE.match(op)
    if mn in ("add", "adds", "add.w", "sub", "subs", "sub.w") and m_add_imm:
        d, rn, imm_txt = m_add_imm.group(1), m_add_imm.group(2), m_add_imm.group(3)
        imm = int(imm_txt, 0)
        base_val = vals.get(rn)
        if base_val is not None:
            vals[d] = (base_val + imm if mn.startswith("add") else base_val - imm) & 0xFFFFFFFF
        else:
            vals.pop(d, None)
        return

    m_add_reg = _ALU_REG_RE.match(op)
    if mn in ("add", "adds", "add.w", "sub", "subs", "sub.w") and m_add_reg:
        d, rn, rm = m_add_reg.group(1), m_add_reg.group(2), m_add_reg.group(3)
        a = vals.get(rn)
        b = vals.get(rm)
        if a is not None and b is not None:
            vals[d] = (a + b if mn.startswith("add") else a - b) & 0xFFFFFFFF
        else:
            vals.pop(d, None)
        return

    m_add8 = re.match(r"^(r\d+),\s*#(-?0x[0-9a-fA-F]+|-?\d+)$", op)
    if mn in ("adds", "add", "subs", "sub") and m_add8:
        d = m_add8.group(1)
        imm = int(m_add8.group(2), 0)
        if d in vals:
            vals[d] = (vals[d] + imm if mn.startswith("add") else vals[d] - imm) & 0xFFFFFFFF
        return

    if mn in ("ldm", "ldmia", "ldm.w", "ldmia.w"):
        for r in re.findall(r"r\d+", op.split(",", 1)[1] if "," in op else ""):
            vals.pop(r, None)
        return

    if op:
        first = op.split(",")[0].strip()
        if re.match(r"^r\d+$", first) and mn not in (
            "str",
            "str.w",
            "strb",
            "strh",
            "ldr",
            "ldr.w",
            "ldrb",
            "ldrh",
            "ldrsb",
            "ldrsh",
            "ldrb.w",
            "ldrh.w",
            "ldrsh.w",
            "ldrsb.w",
        ):
            vals.pop(first, None)


def _block_is_cond_branch(mn: str) -> bool:
    if mn in ("bl", "blx", "b", "b.w", "bx", "bx.w"):
        return False
    if mn.startswith(("bic", "bfi", "bfc", "bkpt")):
        return False
    return mn.startswith("b")


def _block_ends_flow(mn: str, op: str) -> bool:
    if mn in ("b", "b.w", "bx", "bx.w", "tbb", "tbh", "udf"):
        return True
    if mn in ("pop", "pop.w") and "pc" in op:
        return True
    if mn in ("ldr", "ldr.w") and op.startswith("pc,"):
        return True
    return False


def analyze_function_dataflow(
    fn_va: int,
    report: AnalysisReport,
    addr_space: AddressSpace,
    disasm: DisassemblerBackend,
) -> Tuple[List[_MemOp], Dict[int, Dict[str, int]]]:
    fn = report.functions.get(fn_va)
    if fn is None:
        return [], {}
    insns = decode_cfg_function(fn_va, report, addr_space, disasm)
    if not insns:
        return [], {}
    is_thumb = fn.isa == InstructionSet.THUMB
    by_addr = {i.address: i for i in insns}
    idx_by_addr = {i.address: idx for idx, i in enumerate(insns)}
    leaders: Set[int] = {insns[0].address}
    for idx, ins in enumerate(insns):
        mn = ins.mnemonic
        op = ins.op_str
        tgt = _branch_target(op)
        if mn in ("cbz", "cbnz") or _block_is_cond_branch(mn):
            if tgt is not None and tgt in by_addr:
                leaders.add(tgt)
            if idx + 1 < len(insns):
                leaders.add(insns[idx + 1].address)
        elif mn in ("b", "b.w") or _block_ends_flow(mn, op):
            if mn in ("b", "b.w") and tgt is not None and tgt in by_addr:
                leaders.add(tgt)
            if idx + 1 < len(insns):
                leaders.add(insns[idx + 1].address)

    blocks: List[Dict[str, Any]] = []
    cur_block: Optional[Dict[str, Any]] = None
    for ins in insns:
        if ins.address in leaders or cur_block is None:
            cur_block = {"leader": ins.address, "insns": [], "succs": []}
            blocks.append(cur_block)
        cur_block["insns"].append(ins)
    block_by_leader = {b["leader"]: b for b in blocks}

    for bi, blk in enumerate(blocks):
        last = blk["insns"][-1]
        mn = last.mnemonic
        op = last.op_str
        tgt = _branch_target(op)
        next_leader = blocks[bi + 1]["leader"] if bi + 1 < len(blocks) else None
        succs: List[int] = []
        if mn in ("cbz", "cbnz") or _block_is_cond_branch(mn):
            if tgt is not None and tgt in block_by_leader:
                succs.append(tgt)
            if next_leader is not None:
                succs.append(next_leader)
        elif mn in ("b", "b.w"):
            if tgt is not None and tgt in block_by_leader:
                succs.append(tgt)
        elif _block_ends_flow(mn, op):
            succs = []
        else:
            if next_leader is not None:
                succs.append(next_leader)
        blk["succs"] = succs

    entry_leader = blocks[0]["leader"]
    in_states: Dict[int, Optional[Dict[str, int]]] = {b["leader"]: None for b in blocks}
    in_states[entry_leader] = {}
    for _ in range(120):
        changed = False
        for blk in blocks:
            st = in_states.get(blk["leader"])
            if st is None:
                continue
            cur = dict(st)
            for ins in blk["insns"]:
                _step_state(cur, ins, addr_space, is_thumb, None)
            for succ in blk["succs"]:
                if succ not in block_by_leader:
                    continue
                old = in_states.get(succ)
                if old is None:
                    merged = dict(cur)
                else:
                    merged = {k: v for k, v in old.items() if k in cur and cur[k] == v}
                if old is None or merged != old:
                    in_states[succ] = merged
                    changed = True
        if not changed:
            break

    ops: List[_MemOp] = []
    snapshots: Dict[int, Dict[str, int]] = {}
    for blk in blocks:
        st = in_states.get(blk["leader"])
        if st is None:
            continue
        cur = dict(st)
        for ins in blk["insns"]:
            snapshots[ins.address] = dict(cur)
            _step_state(cur, ins, addr_space, is_thumb, ops)
    return ops, snapshots


def is_modern_oppo_lk(report: AnalysisReport) -> bool:
    for se in report.strings:
        low = se.value.lower()
        for marker in _MODERN_MARKERS:
            if marker.lower() in low:
                return True
    return False


def check_bss_range(report: AnalysisReport, addr: int) -> bool:
    for region in report.regions:
        if region.kind == RegionKind.BSS:
            return region.vaddr <= addr < region.vaddr + region.size
    return False


def discover_modern_hook(
    report: AnalysisReport,
    addr_space: AddressSpace,
    disasm: DisassemblerBackend,
    boot_select_va: Optional[int] = None,
    app_init_va: Optional[int] = None,
    g_boot_mode_addr: Optional[int] = None,
    fastboot_value: Optional[int] = None,
) -> Optional[ModernHookInfo]:
    role_map = {f.role: f for f in report.subsystem_findings}
    if app_init_va is None and "boot_app_init" in role_map:
        app_init_va = role_map["boot_app_init"].address
    if boot_select_va is None and "boot_mode_select" in role_map:
        boot_select_va = role_map["boot_mode_select"].address
    if app_init_va is None or app_init_va not in report.functions:
        return None
    storage_va = role_map["boot_linux_from_storage"].address if "boot_linux_from_storage" in role_map else None
    if g_boot_mode_addr is None:
        bm = discover_modern_boot_mode_variable(
            report,
            addr_space,
            disasm,
            boot_select_va=boot_select_va,
            app_init_va=app_init_va,
            storage_loader_va=storage_va,
        )
        if bm is not None:
            g_boot_mode_addr = bm.variable_address
            if fastboot_value is None and bm.fastboot_value is not None:
                fastboot_value = bm.fastboot_value
    if fastboot_value is None:
        fastboot_value = 0x63
    if g_boot_mode_addr is None:
        return None
    fn = report.functions[app_init_va]
    insns = decode_cfg_function(app_init_va, report, addr_space, disasm)
    if not insns:
        return None
    for idx, ins in enumerate(insns):
        if ins.mnemonic not in ("cmp", "cmp.w"):
            continue
        parts = [p.strip() for p in ins.op_str.split(",")]
        if len(parts) != 2:
            continue
        cmp_reg = parts[0]
        if not re.match(r"^r\d+$", cmp_reg):
            continue
        cmp_imm = _parse_num(parts[1])
        if cmp_imm != fastboot_value:
            continue
        if idx < 2:
            continue
        load2 = insns[idx - 1]
        load1 = insns[idx - 2]
        if load1.address + load1.size != load2.address or load2.address + load2.size != ins.address:
            continue
        if load1.size + load2.size != 4:
            continue
        if load1.mnemonic not in ("ldr", "ldr.w") or load2.mnemonic not in ("ldr", "ldr.w"):
            continue
        m2 = re.match(r"^([a-z0-9]+),\s*\[([a-z0-9]+)\]$", load2.op_str.strip())
        if not m2 or m2.group(1) != cmp_reg:
            continue
        base_reg = m2.group(2)
        if not re.match(r"^(r\d+|ip)$", base_reg):
            continue
        m1_idx = _MEM_IDX_RE.match(load1.op_str.strip())
        m1_imm = _MEM_IMM_RE.match(load1.op_str.strip())
        if m1_idx:
            if m1_idx.group(1) != base_reg:
                continue
        elif m1_imm:
            if m1_imm.group(1) != base_reg:
                continue
        else:
            continue
        raw = addr_space.read_bytes(load1.address, 4)
        if not raw:
            continue
        prev_ins = insns[idx - 3] if idx >= 3 else None
        if prev_ins is not None and prev_ins.mnemonic.startswith("it"):
            continue
        return ModernHookInfo(
            function_addr=app_init_va,
            function_name=fn.name,
            site_addr=load1.address,
            original_bytes=raw,
            original_instruction=f"{load1.mnemonic} {load1.op_str}; {load2.mnemonic} {load2.op_str}".strip(),
            target_addr=g_boot_mode_addr,
            target_name="g_boot_mode",
            hook_kind="boot_app_init_gmode_load",
        )
    return None


def discover_modern_boot_mode_variable(
    report: AnalysisReport,
    addr_space: AddressSpace,
    disasm: DisassemblerBackend,
    boot_select_va: Optional[int] = None,
    app_init_va: Optional[int] = None,
    storage_loader_va: Optional[int] = None,
) -> Optional[BootModeVariableInfo]:
    role_map = {f.role: f for f in report.subsystem_findings}
    if boot_select_va is None and "boot_mode_select" in role_map:
        boot_select_va = role_map["boot_mode_select"].address
    if app_init_va is None and "boot_app_init" in role_map:
        app_init_va = role_map["boot_app_init"].address
    if storage_loader_va is None and "boot_linux_from_storage" in role_map:
        storage_loader_va = role_map["boot_linux_from_storage"].address
    if boot_select_va is None or boot_select_va not in report.functions:
        return None

    ops, _snapshots = analyze_function_dataflow(boot_select_va, report, addr_space, disasm)
    if not ops:
        return None

    candidate_scores: Dict[int, Tuple[int, int, int, int]] = {}
    slot_for_var: Dict[int, int] = {}
    for e in ops:
        if e.kind == "read" and e.size == 4 and e.value is not None:
            if addr_space.contains_va(e.addr) and check_bss_range(report, e.value):
                writes = [
                    w
                    for w in ops
                    if w.kind == "write"
                    and w.base_value == e.value
                    and w.offset == 0
                    and w.value is not None
                    and w.value in (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x63, 0x64)
                ]
                reads = [
                    r
                    for r in ops
                    if r.kind == "read"
                    and r.base_value == e.value
                    and r.offset == 0
                    and r.addr == e.value
                ]
                score = len(writes) * 3 + len(reads)
                if score > 0:
                    prev = candidate_scores.get(e.value, (0, 0, 0, 0))
                    if score > prev[0]:
                        candidate_scores[e.value] = (score, len(writes), len(reads), e.addr)
                    slot_for_var.setdefault(e.value, e.addr)

    if not candidate_scores:
        return None
    var_addr, best = max(candidate_scores.items(), key=lambda kv: kv[1][0])
    if best[0] < 2:
        return None
    writes = [
        w
        for w in ops
        if w.kind == "write"
        and w.base_value == var_addr
        and w.offset == 0
        and w.value is not None
        and w.value in (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x63, 0x64)
    ]
    write_values = {int(w.value) for w in writes if w.value is not None}
    fastboot_value = 0x63 if 0x63 in write_values else None
    recovery_value = 2 if 2 in write_values else None

    readers: Set[int] = set()
    for fva in (app_init_va, storage_loader_va):
        if fva is not None and fva in report.functions:
            readers.add(fva)
    writers = {boot_select_va}

    ev_list: List[Evidence] = []
    slot_addr = slot_for_var.get(var_addr)
    if slot_addr is not None:
        ev_list.append(
            Evidence(
                "modern_got_boot_mode_slot",
                f"Boot mode selector 0x{boot_select_va:08x} resolves GOT slot 0x{slot_addr:08x} to runtime variable 0x{var_addr:08x}",
                slot_addr,
                0.9,
            )
        )
    if writes:
        ev_list.append(
            Evidence(
                "modern_boot_mode_write",
                f"Modern boot mode selector 0x{boot_select_va:08x} writes mode values {sorted(write_values)} to 0x{var_addr:08x}",
                writes[0].ins_addr,
                0.95,
            )
        )
    for r in ops:
        if r.kind == "read" and r.base_value == var_addr and r.offset == 0 and r.addr == var_addr:
            ev_list.append(
                Evidence(
                    "modern_boot_mode_read",
                    f"Modern boot mode selector reads 0x{var_addr:08x}",
                    r.ins_addr,
                    0.8,
                )
            )
            break

    info = BootModeVariableInfo(
        ref_address=slot_addr,
        variable_address=var_addr,
        confidence=ConfidenceLevel.CONFIRMED if (writes and len(readers) >= 1) else ConfidenceLevel.INFERRED,
        normal_value=0,
        fastboot_value=fastboot_value,
        recovery_value=recovery_value,
        download_value=None,
        writer_functions=sorted(writers),
        reader_functions=sorted(readers),
        evidence=ev_list,
    )
    return info


def _role_address(report: AnalysisReport, role: str) -> Optional[int]:
    for f in report.subsystem_findings:
        if f.role == role:
            return f.address
    return None


def _linear_thumb_insns(
    addr_space: AddressSpace,
    disasm: DisassemblerBackend,
    va: int,
    size: int,
) -> List[Any]:
    raw = addr_space.read_bytes(va, size)
    if not raw:
        return []
    try:
        return list(disasm.disasm_range(raw, va, InstructionSet.THUMB, detail=False))
    except Exception:
        return []


def _resolve_pc_relative_globals(addr_space: AddressSpace, insns: List[Any]) -> List[Tuple[int, int]]:
    lits: Dict[str, Tuple[int, Optional[int]]] = {}
    results: List[Tuple[int, int]] = []
    for ins in insns:
        s = ins.op_str.strip()
        m = _LDR_PC_RE.match(s)
        if ins.mnemonic in ("ldr", "ldr.w") and m:
            w = int(m.group(2), 0) if m.group(2) else 0
            lit = ((ins.address + 4) & ~3) + w
            v = addr_space.read_u32(lit)
            lits[m.group(1)] = (ins.address, v)
        m2 = re.match(r"^(r\d+|sl|sb|fp|ip|lr), pc$", s)
        if m2 and m2.group(1) in lits:
            pa, val = lits[m2.group(1)]
            if 0 <= ins.address - pa <= 40 and val is not None:
                results.append((ins.address, (ins.address + 4 + val) & 0xFFFFFFFF))
    return results


def _writable_global_ranges(report: AnalysisReport) -> List[Tuple[int, int]]:
    return [
        (rg.vaddr, rg.vaddr + rg.size)
        for rg in report.regions
        if rg.kind in (RegionKind.DATA, RegionKind.BSS)
    ]


def _discover_video_text_primitives_fallback(
    report: AnalysisReport,
    addr_space: AddressSpace,
    disasm: DisassemblerBackend,
) -> Tuple[Optional[int], Optional[int], Optional[int]]:
    writable = _writable_global_ranges(report)

    def in_writable(addr: int) -> bool:
        return any(lo <= addr < hi for lo, hi in writable)

    wrappers: List[Tuple[int, int]] = []
    for va, fn in report.functions.items():
        if fn.isa != InstructionSet.THUMB:
            continue
        total_size = 0
        if 24 <= fn.size <= 100:
            total_size = fn.size
        elif 0 < fn.size < 24:
            cont = report.functions.get(va + fn.size)
            if cont is None or cont.isa != InstructionSet.THUMB:
                continue
            if not (24 <= fn.size + cont.size <= 100):
                continue
            total_size = fn.size + cont.size
        else:
            continue
        insns = _linear_thumb_insns(addr_space, disasm, va, total_size)
        if not insns:
            continue
        if not any(i.mnemonic == "push" and "r0, r1, r2, r3" in i.op_str for i in insns):
            continue
        if not any(i.mnemonic == "bx" and i.op_str.strip() == "lr" for i in insns):
            continue
        big_buf = False
        for ins in insns:
            if ins.mnemonic == "sub" and ins.op_str.startswith("sp, #"):
                try:
                    if int(ins.op_str.split("#", 1)[1], 0) >= 0x100:
                        big_buf = True
                except ValueError:
                    pass
        if not big_buf:
            continue
        if not any(
            i.mnemonic == "add" and i.op_str.strip().startswith("sp, #0x10")
            for i in insns
        ):
            continue
        calls = [i for i in insns if i.mnemonic == "bl"]
        if len(calls) != 2:
            continue
        draw_va = _branch_target(calls[1].op_str)
        if draw_va is None or draw_va not in report.functions:
            continue
        wrappers.append((va, draw_va))
    if not wrappers:
        return None, None, None

    def wrapper_score(item: Tuple[int, int]) -> int:
        va, draw_va = item
        score = 0
        draw_fn = report.functions.get(draw_va)
        if draw_fn:
            low = " ".join(draw_fn.string_refs).lower()
            if any(k in low for k in ("font", "scale", "draw", "coordinate")):
                score += 3
        if report.functions[va].callers:
            score += 1
        return score

    wrappers.sort(key=wrapper_score, reverse=True)
    printf_va, draw_va = wrappers[0]
    draw_fn = report.functions.get(draw_va)
    draw_insns = _linear_thumb_insns(addr_space, disasm, draw_va, draw_fn.size) if draw_fn else []
    draw_callees: List[int] = []
    for ins in draw_insns:
        if ins.mnemonic in ("bl", "blx"):
            tgt = _branch_target(ins.op_str)
            if tgt in report.functions and tgt not in draw_callees:
                draw_callees.append(tgt)

    cursor_globals: Optional[Set[int]] = None
    for gva in draw_callees:
        gfn = report.functions[gva]
        if gfn.isa != InstructionSet.THUMB or gfn.size > 80:
            continue
        gins = _linear_thumb_insns(addr_space, disasm, gva, gfn.size)
        data_globals = {
            addr for _ins_addr, addr in _resolve_pc_relative_globals(addr_space, gins) if in_writable(addr)
        }
        if len(data_globals) >= 2:
            cursor_globals = data_globals
            break

    cursor_va: Optional[int] = None
    if cursor_globals:
        excluded = {printf_va, draw_va, *draw_callees}
        candidates: List[Tuple[int, int]] = []
        for va, fn in report.functions.items():
            if va in excluded or fn.isa != InstructionSet.THUMB or not (8 <= fn.size <= 100):
                continue
            insns = _linear_thumb_insns(addr_space, disasm, va, fn.size)
            if not insns:
                continue
            globs = {addr for _ins_addr, addr in _resolve_pc_relative_globals(addr_space, insns)}
            if cursor_globals.issubset(globs) and any(i.mnemonic.startswith("str") for i in insns):
                candidates.append((fn.size, va))
        if candidates:
            candidates.sort()
            cursor_va = candidates[0][1]

    clear_va: Optional[int] = None
    co_called: Set[int] = set()
    for fn in report.functions.values():
        if printf_va in fn.callees:
            co_called.update(fn.callees)
    clear_candidates: List[Tuple[int, int, int]] = []
    for va in co_called:
        fn = report.functions.get(va)
        if not fn or fn.isa != InstructionSet.THUMB or not (16 <= fn.size <= 80):
            continue
        if va in (printf_va, cursor_va, draw_va):
            continue
        insns = _linear_thumb_insns(addr_space, disasm, va, fn.size)
        if not insns:
            continue
        has_blx = any(i.mnemonic == "blx" for i in insns)
        last = insns[-1]
        has_tail = last.mnemonic in ("b.w", "b") and last.op_str.strip().startswith("#")
        if not (has_blx and has_tail):
            continue
        branchy = any(
            i.mnemonic in ("cbz", "cbnz")
            or (i.mnemonic.startswith("b") and i.mnemonic not in ("bl", "blx", "b", "b.w"))
            for i in insns
        )
        clear_candidates.append((1 if branchy else 0, fn.size, va))
    if clear_candidates:
        clear_candidates.sort()
        clear_va = clear_candidates[0][2]

    return printf_va, clear_va, cursor_va


def _find_video_primitives_legacy(
    report: AnalysisReport,
    addr_space: AddressSpace,
    disasm: DisassemblerBackend,
) -> Tuple[Optional[int], Optional[int], Optional[int]]:
    fastboot_va = _role_address(report, "fastboot_init")
    if fastboot_va is None or fastboot_va not in report.functions:
        for va, fn in report.functions.items():
            if fn.name.lower() == "fastboot_init":
                fastboot_va = va
                break
    if fastboot_va is None or fastboot_va not in report.functions:
        return None, None, None

    banner_src: Optional[int] = None
    for xr in report.xrefs:
        if xr.source_func != fastboot_va:
            continue
        if xr.xref_type.value != "STRING_REF":
            continue
        low = xr.target_preview.lower()
        if "fastboot" in low and "mode]" in low:
            banner_src = xr.source_addr
            break
    if banner_src is None:
        return None, None, None

    insns = decode_cfg_function(fastboot_va, report, addr_space, disasm)
    if not insns:
        return None, None, None
    calls: List[Tuple[int, int]] = []
    for ins in insns:
        if ins.mnemonic in ("bl", "blx"):
            tgt = _branch_target(ins.op_str)
            if tgt is not None:
                calls.append((ins.address, tgt))
    after = [c for c in calls if c[0] >= banner_src and (c[0] - banner_src) <= 16]
    if not after:
        after = [c for c in calls if c[0] > banner_src]
    if not after:
        return None, None, None
    vid_addr, printf_addr = after[0]
    before = [c for c in calls if c[0] < vid_addr]
    if len(before) < 3:
        return printf_addr, None, None
    set_cursor_addr = before[-1][1]
    clear_addr = before[-3][1]
    return printf_addr, clear_addr, set_cursor_addr


def _find_video_primitives(
    report: AnalysisReport,
    addr_space: AddressSpace,
    disasm: DisassemblerBackend,
) -> Tuple[Optional[int], Optional[int], Optional[int]]:
    legacy = _find_video_primitives_legacy(report, addr_space, disasm)
    if all(x is not None for x in legacy):
        return legacy
    fallback = _discover_video_text_primitives_fallback(report, addr_space, disasm)
    return (
        legacy[0] if legacy[0] is not None else fallback[0],
        legacy[1] if legacy[1] is not None else fallback[1],
        legacy[2] if legacy[2] is not None else fallback[2],
    )


def _find_backlight_on(report: AnalysisReport) -> Optional[int]:
    best: Optional[int] = None
    for se in report.strings:
        low = se.value.lower()
        if "backlight_on" not in low and "backlight on:level" not in low:
            continue
        for fva in se.xref_functions:
            if fva in report.functions:
                return fva
        if best is None and se.xref_functions:
            for fva in se.xref_functions:
                if fva in report.functions:
                    best = fva
    role_ui = _role_address(report, "charging_display_ui")
    return best or role_ui


def _find_display_set_backlight(
    report: AnalysisReport,
    addr_space: AddressSpace,
    disasm: DisassemblerBackend,
) -> Optional[int]:
    target_strings: Set[int] = set()
    for se in report.strings:
        low = se.value.lower()
        if "primary_display_setbacklight" not in low:
            continue
        for fva in se.xref_functions:
            fn = report.functions.get(fva)
            if fn is not None and fn.isa == InstructionSet.THUMB and fn.size >= 16:
                return fva
        target_strings.add(se.vaddr)
    for va, fn in report.functions.items():
        if fn.isa != InstructionSet.THUMB or fn.size < 16:
            continue
        if any("primary_display_setbacklight" in s.lower() for s in fn.string_refs):
            return va
    if target_strings:
        refs = _scan_code_pc_refs(report, addr_space, disasm, target_strings)
        for ref_addr, _tgt in refs:
            start = _find_function_start_for_address(ref_addr, report, addr_space, disasm)
            if start is not None:
                return start
    return None


def _payload_code_scan_bounds(report: AnalysisReport, addr_space: AddressSpace) -> Tuple[int, int]:
    base = addr_space.base_address
    payload_len = len(addr_space.payload)
    code_kinds = {
        RegionKind.CODE_ARM,
        RegionKind.CODE_THUMB,
        RegionKind.CODE_MIXED,
        RegionKind.CODE_AARCH64,
    }
    lows: List[int] = []
    highs: List[int] = []
    for region in report.regions:
        if region.kind not in code_kinds:
            continue
        lo = region.vaddr - base
        hi = lo + region.size
        lows.append(max(0, lo))
        highs.append(min(payload_len, hi))
    if not lows or not highs:
        return 0, payload_len
    return min(lows), max(highs)


def _find_key_struct_and_offsets(
    report: AnalysisReport,
    addr_space: AddressSpace,
    disasm: DisassemblerBackend,
    boot_select_va: Optional[int],
    key_detect_addr: Optional[int],
) -> Tuple[Optional[int], Optional[int], Optional[int]]:
    if boot_select_va is None or boot_select_va not in report.functions:
        return None, None, None
    insns = decode_cfg_function(boot_select_va, report, addr_space, disasm)
    if not insns:
        return None, None, None
    ops, _snapshots = analyze_function_dataflow(boot_select_va, report, addr_space, disasm)
    calls = [
        (ins.address, _branch_target(ins.op_str))
        for ins in insns
        if ins.mnemonic in ("bl", "blx")
    ]

    key_up: Optional[int] = None
    key_struct: Optional[int] = None
    ldrh_events = [e for e in ops if e.kind == "read" and e.size == 2 and e.mnemonic.startswith("ldrh")]
    for call_addr, tgt in calls:
        if key_detect_addr is not None and tgt != key_detect_addr:
            continue
        near = [e for e in ldrh_events if 0 < call_addr - e.ins_addr <= 12]
        if not near:
            continue
        e = near[-1]
        if e.base_value is not None:
            key_struct = e.base_value
            key_up = e.offset
            break

    if key_struct is None or key_up is None:
        return None, None, None

    offsets: Set[int] = set()
    base_va = addr_space.base_address
    payload = addr_space.payload
    scan_lo, scan_hi = _payload_code_scan_bounds(report, addr_space)
    scan_lo = max(0, scan_lo)
    scan_hi = min(len(payload) - 12, scan_hi)
    for off in range(scan_lo, scan_hi, 2):
        hw1 = struct.unpack_from("<H", payload, off)[0]
        if (hw1 & 0xFFF0) != 0xF8B0:
            continue
        hw2 = struct.unpack_from("<H", payload, off + 2)[0]
        imm = hw2 & 0xFFF
        if imm == 0:
            continue
        a = base_va + off
        tail = payload[off + 4 : off + 4 + 10]
        for t in disasm.disasm_range(tail, a + 4, InstructionSet.THUMB, detail=False, count=4):
            if t.mnemonic in ("bl", "blx") and _branch_target(t.op_str) is not None:
                tgt = _branch_target(t.op_str)
                if key_detect_addr is not None and tgt == key_detect_addr:
                    offsets.add(imm)
                break
            if t.mnemonic.startswith("b"):
                break

    boot_key_offset = key_up
    nav_key_offset: Optional[int] = None
    others = [o for o in offsets if o != boot_key_offset]
    if others:
        others.sort(key=lambda o: (abs(o - boot_key_offset), o))
        nav_key_offset = others[0]
    else:
        nav_key_offset = boot_key_offset + 4
    return key_struct, nav_key_offset, boot_key_offset


def _find_key_power_offset(
    report: AnalysisReport,
    addr_space: AddressSpace,
    disasm: DisassemblerBackend,
    key_detect_va: Optional[int],
    key_struct_addr: Optional[int],
) -> Optional[int]:
    if key_detect_va is None or key_struct_addr is None or key_detect_va not in report.functions:
        return None
    ops, _snapshots = analyze_function_dataflow(key_detect_va, report, addr_space, disasm)
    reads = [
        (e.ins_addr, e.offset)
        for e in ops
        if e.kind == "read" and e.base_value == key_struct_addr and 0 < e.offset < 0x100
    ]
    if not reads:
        return None
    reads.sort()
    return reads[0][1]


def _find_delay_ms_function(
    report: AnalysisReport,
    addr_space: AddressSpace,
    disasm: DisassemblerBackend,
    boot_select_va: Optional[int],
    key_detect_va: Optional[int],
) -> Optional[int]:
    if boot_select_va is None or boot_select_va not in report.functions:
        return None
    insns = decode_cfg_function(boot_select_va, report, addr_space, disasm)
    key_calls = [
        ins.address
        for ins in insns
        if ins.mnemonic in ("bl", "blx")
        and key_detect_va is not None
        and _branch_target(ins.op_str) == key_detect_va
    ]
    after_key = min(key_calls) if key_calls else None
    for idx in range(len(insns) - 1):
        cur = insns[idx]
        nxt = insns[idx + 1]
        if after_key is not None and cur.address <= after_key:
            continue
        if cur.mnemonic not in ("movs", "mov", "mov.w", "movw"):
            continue
        m = re.match(r"^r0,\s*#(0x[0-9a-fA-F]+|\d+)$", cur.op_str.strip())
        if not m:
            continue
        val = int(m.group(1), 0)
        if val not in (10, 20, 100, 1000, 3000):
            continue
        if nxt.address != cur.address + cur.size:
            continue
        if nxt.mnemonic not in ("bl", "blx"):
            continue
        tgt = _branch_target(nxt.op_str)
        if tgt is not None and tgt in report.functions and tgt != boot_select_va:
            return tgt
    for wanted_ms in (3000, 2000, 1000, 500, 100):
        counts: Dict[int, int] = {}
        for va, fn in report.functions.items():
            if fn.isa != InstructionSet.THUMB or fn.size < 8:
                continue
            insns = _linear_thumb_insns(addr_space, disasm, va, fn.size)
            for cur, nxt in zip(insns, insns[1:]):
                if cur.mnemonic not in ("movs", "mov", "mov.w", "movw"):
                    continue
                if nxt.mnemonic not in ("bl", "blx"):
                    continue
                if nxt.address != cur.address + cur.size:
                    continue
                m = re.match(r"^r0,\s*#(0x[0-9a-fA-F]+|\d+)$", cur.op_str.strip())
                if not m:
                    continue
                if int(m.group(1), 0) != wanted_ms:
                    continue
                tgt = _branch_target(nxt.op_str)
                if tgt is None or tgt not in report.functions or tgt == va:
                    continue
                if report.functions[tgt].size > 64:
                    continue
                counts[tgt] = counts.get(tgt, 0) + 1
        if counts:
            return max(counts, key=lambda t: counts[t])
    return None


def _find_wdt_restart_function(
    report: AnalysisReport,
    addr_space: AddressSpace,
    disasm: DisassemblerBackend,
) -> Optional[int]:
    matches: List[int] = []
    for va, fn in report.functions.items():
        if fn.size <= 0 or fn.size > 64:
            continue
        if fn.isa != InstructionSet.THUMB:
            continue
        insns = decode_cfg_function(va, report, addr_space, disasm)
        if not insns:
            continue
        has_magic = False
        has_store = False
        for ins in insns:
            if ins.mnemonic in ("movw", "mov") and "#0x1971" in ins.op_str.lower():
                has_magic = True
            if ins.mnemonic.startswith("str"):
                has_store = True
        if has_magic and has_store:
            matches.append(va)
    if len(matches) == 1:
        return matches[0]
    return matches[0] if matches else None


def _find_wdt_disable_function(
    report: AnalysisReport,
    addr_space: AddressSpace,
    disasm: DisassemblerBackend,
) -> Tuple[Optional[int], Optional[int]]:
    for va, fn in report.functions.items():
        if fn.size <= 0 or fn.size > 48 or fn.isa != InstructionSet.THUMB:
            continue
        insns = decode_cfg_function(va, report, addr_space, disasm)
        if not insns:
            continue
        has_mode_key = any(
            ins.mnemonic in ("orr", "orr.w") and "#0x22000000" in ins.op_str.lower()
            for ins in insns
        )
        has_bic_one = any(
            ins.mnemonic in ("bic", "bic.w") and ins.op_str.lower().endswith("#1")
            for ins in insns
        )
        has_store = any(ins.mnemonic.startswith("str") for ins in insns)
        if has_mode_key and has_bic_one and has_store:
            mode_reg: Optional[int] = None
            low_part: Optional[int] = None
            high_part: Optional[int] = None
            for ins in insns:
                op = ins.op_str.lower()
                if ins.mnemonic in ("mov", "mov.w", "movw") and "#" in op:
                    m = re.match(r"^r\d+,\s*#(0x[0-9a-f]+|\d+)$", op.strip())
                    if m:
                        low_part = int(m.group(1), 0)
                elif ins.mnemonic == "movt" and "#" in op:
                    m = re.match(r"^r\d+,\s*#(0x[0-9a-f]+|\d+)$", op.strip())
                    if m:
                        high_part = int(m.group(1), 0)
            if low_part is not None and high_part is not None:
                mode_reg = ((high_part & 0xFFFF) << 16) | (low_part & 0xFFFF)
            return va, mode_reg
    return None, None


def _discover_cfb_console_32bit_globals(
    report: AnalysisReport,
    addr_space: AddressSpace,
    disasm: DisassemblerBackend,
    clear_va: Optional[int],
    cursor_va: Optional[int],
) -> Tuple[Optional[int], Optional[int], Optional[int], Optional[int], Optional[int], str, int]:
    pgd_ptr_var: Optional[int] = None
    fgx_var: Optional[int] = None
    bgx_var: Optional[int] = None
    eorx_var: Optional[int] = None
    mt_disp_update_addr: Optional[int] = None
    pixel_format = "UNKNOWN"
    bpp = 0

    if clear_va is not None and clear_va in report.functions:
        cins = _linear_thumb_insns(addr_space, disasm, clear_va, report.functions[clear_va].size)
        for _ia, tgt in _resolve_pc_relative_globals(addr_space, cins):
            if check_bss_range(report, tgt):
                pgd_ptr_var = tgt
                break
        if cins and cins[-1].mnemonic in ("b.w", "b"):
            mt_disp_update_addr = _branch_target(cins[-1].op_str)

    if cursor_va is not None and cursor_va in report.functions:
        drv_va: Optional[int] = None
        for caller_va in report.functions[cursor_va].callers:
            cfn = report.functions.get(caller_va)
            if cfn is None or cfn.isa != InstructionSet.THUMB:
                continue
            cins = _linear_thumb_insns(addr_space, disasm, caller_va, cfn.size)
            if any(i.mnemonic == "tbb" for i in cins):
                drv_va = caller_va
                break
        if drv_va is not None:
            dfn = report.functions[drv_va]
            dins = _linear_thumb_insns(addr_space, disasm, drv_va, dfn.size)
            pic_map = dict(_resolve_pc_relative_globals(addr_space, dins))
            for idx, ins in enumerate(dins):
                if ins.mnemonic in ("movw", "mov") and "#0xa0a0" in ins.op_str.lower():
                    reg_map: Dict[str, int] = {}
                    for j in range(max(0, idx - 3), min(len(dins), idx + 14)):
                        ji = dins[j]
                        if ji.mnemonic == "add" and ji.op_str.strip().endswith(", pc") and ji.address in pic_map:
                            reg_map[ji.op_str.split(",")[0].strip()] = pic_map[ji.address]
                    for j in range(idx, min(len(dins), idx + 18)):
                        ji = dins[j]
                        if ji.mnemonic == "str" and ji.op_str.strip().startswith("r5, ["):
                            base_r = ji.op_str.split("[", 1)[1].rstrip("]")
                            if base_r in reg_map:
                                fgx_var = reg_map[base_r]
                        elif ji.mnemonic in ("str.w", "str") and ji.op_str.strip().startswith("r8, ["):
                            base_r = ji.op_str.split("[", 1)[1].rstrip("]")
                            if base_r in reg_map:
                                bgx_var = reg_map[base_r]
                    if fgx_var is None or bgx_var is None:
                        vals = list(reg_map.values())
                        if len(vals) >= 2:
                            fgx_var = fgx_var or vals[0]
                            bgx_var = bgx_var or vals[1]
                    break
            for idx, ins in enumerate(dins):
                if ins.mnemonic == "str.w" and "r3, [sl]" in ins.op_str:
                    for j in range(max(0, idx - 16), idx):
                        ji = dins[j]
                        if ji.mnemonic == "add" and ji.op_str.strip() in ("sl, pc", "r10, pc"):
                            if ji.address in pic_map:
                                eorx_var = pic_map[ji.address]
                                break
                    break
            if eorx_var is None:
                for idx, ins in enumerate(dins):
                    if ins.mnemonic == "eor.w":
                        for j in range(max(0, idx - 25), idx):
                            ji = dins[j]
                            if ji.mnemonic == "ldr.w" and "sl," in ji.op_str:
                                m_sl = _LDR_PC_RE.match(ji.op_str.strip())
                                if m_sl:
                                    w = int(m_sl.group(2), 0) if m_sl.group(2) else 0
                                    lit = ((ji.address + 4) & ~3) + w
                                    lv = addr_space.read_u32(lit)
                                    if lv is not None:
                                        for k in range(j + 1, min(len(dins), j + 10)):
                                            if dins[k].mnemonic == "add" and dins[k].op_str.strip().startswith("sl, pc"):
                                                eorx_var = (dins[k].address + 4 + lv) & 0xFFFFFFFF
                                                break
                                break
            for idx, ins in enumerate(dins):
                if ins.mnemonic == "str" and "#0x28]" in ins.op_str:
                    break
            for ins in dins:
                if ins.mnemonic == "bl":
                    tgt = _branch_target(ins.op_str)
                    if tgt is None or tgt not in report.functions:
                        continue
                    tfn = report.functions[tgt]
                    if tfn.size > 160 or tfn.isa != InstructionSet.THUMB:
                        continue
                    tins = _linear_thumb_insns(addr_space, disasm, tgt, tfn.size)
                    t_ops = " ".join(i.op_str for i in tins)
                    if "#0x28]" in t_ops and "#0x2c]" in t_ops and "#0x38]" in t_ops and "#0x3c]" in t_ops:
                        reg_imm: Dict[str, int] = {}
                        gdf_idx: Optional[int] = None
                        for ti in tins:
                            if ti.mnemonic in ("movs", "mov") and "#" in ti.op_str:
                                parts = [p.strip() for p in ti.op_str.split(",")]
                                if len(parts) == 2 and parts[1].startswith("#"):
                                    pv = _parse_num(parts[1])
                                    if pv is not None:
                                        reg_imm[parts[0]] = pv
                            elif ti.mnemonic == "str" and "#0x28]" in ti.op_str:
                                sr = ti.op_str.split(",")[0].strip()
                                gdf_idx = reg_imm.get(sr)
                        if gdf_idx == 3:
                            pixel_format = "ARGB8888"
                            bpp = 4
                        elif gdf_idx == 2:
                            pixel_format = "RGB565"
                            bpp = 2
                        elif gdf_idx == 4:
                            pixel_format = "XRGB8888"
                            bpp = 4
                        break
            if fgx_var is None and eorx_var is not None and bgx_var is not None:
                pass
            if fgx_var is not None and bgx_var is not None and eorx_var is None:
                for ins in dins:
                    if ins.address in pic_map:
                        cand_va = pic_map[ins.address]
                        if (
                            cand_va != pgd_ptr_var
                            and cand_va != fgx_var
                            and cand_va != bgx_var
                            and check_bss_range(report, cand_va)
                            and abs(cand_va - fgx_var) <= 0x40
                        ):
                            pass

    if (
        clear_va is not None
        and pgd_ptr_var is not None
        and (fgx_var is None or bgx_var is None or eorx_var is None or pixel_format == "UNKNOWN")
    ):
        def _gdf_from_hw_init(hw_va: int) -> Tuple[str, int]:
            tfn = report.functions.get(hw_va)
            span = tfn.size if (tfn is not None and 0 < tfn.size <= 256) else 192
            tins = _linear_thumb_insns(addr_space, disasm, hw_va, span)
            t_ops = " ".join(i.op_str for i in tins)
            if "#0x28]" in t_ops and "#0x2c]" in t_ops and "#0x38]" in t_ops and "#0x3c]" in t_ops:
                reg_imm: Dict[str, int] = {}
                gdf_idx: Optional[int] = None
                for ti in tins:
                    if ti.mnemonic in ("movs", "mov") and "#" in ti.op_str:
                        parts = [p.strip() for p in ti.op_str.split(",")]
                        if len(parts) == 2 and parts[1].startswith("#"):
                            pv = _parse_num(parts[1])
                            if pv is not None:
                                reg_imm[parts[0]] = pv
                    elif ti.mnemonic == "str" and "#0x28]" in ti.op_str:
                        sr = ti.op_str.split(",")[0].strip()
                        gdf_idx = reg_imm.get(sr)
                if gdf_idx == 3:
                    return "ARGB8888", 4
                if gdf_idx == 2:
                    return "RGB565", 2
                if gdf_idx == 4:
                    return "XRGB8888", 4
            return "UNKNOWN", 0

        if pixel_format == "UNKNOWN":
            scan_start = max(addr_space.base_address, clear_va)
            scan_end = min(addr_space.base_address + len(addr_space.payload), clear_va + 0x500)
            for cand in range(scan_start, scan_end, 2):
                raw = addr_space.read_bytes(cand, 4)
                if not raw:
                    break
                head = _linear_thumb_insns(addr_space, disasm, cand, 24)
                if len(head) < 4:
                    continue
                if head[0].mnemonic not in ("push", "push.w") or "lr" not in head[0].op_str:
                    continue
                if head[1].mnemonic != "bl":
                    continue
                hw_tgt = _branch_target(head[1].op_str)
                if hw_tgt is None:
                    continue
                pic_head = dict(_resolve_pc_relative_globals(addr_space, head))
                if pgd_ptr_var not in pic_head.values():
                    continue
                fmt, cand_bpp = _gdf_from_hw_init(hw_tgt)
                if fmt != "UNKNOWN":
                    pixel_format = fmt
                    bpp = cand_bpp
                    break

        if fgx_var is None or bgx_var is None or eorx_var is None:
            setter_lo = max(addr_space.base_address, clear_va - 0x800)
            setter_hi = min(addr_space.base_address + len(addr_space.payload), clear_va + 0x200)
            color_tuples: List[Tuple[int, int, int, int]] = []
            for fva, fn in sorted(report.functions.items()):
                if fn.isa != InstructionSet.THUMB or not (setter_lo <= fva <= setter_hi):
                    continue
                if fn.size < 24 or fn.size > 0x400:
                    continue
                setter_insns = _linear_thumb_insns(addr_space, disasm, fva, fn.size)
                setter_pic = dict(_resolve_pc_relative_globals(addr_space, setter_insns))
                for idx in range(len(setter_insns) - 6):
                    win = setter_insns[idx : idx + 7]
                    if (
                        win[5].mnemonic in ("eors", "eor")
                        and win[6].mnemonic in ("str", "str.w")
                        and win[0].mnemonic in ("ldr", "ldr.w")
                        and win[1].mnemonic in ("ldr", "ldr.w")
                        and win[2].mnemonic == "add"
                        and win[2].op_str.strip().endswith(", pc")
                        and win[4].mnemonic == "add"
                        and win[4].op_str.strip().endswith(", pc")
                    ):
                        other_va = setter_pic.get(win[2].address)
                        eor_va = setter_pic.get(win[4].address)
                        if other_va is None or eor_va is None:
                            continue
                        if not (check_bss_range(report, other_va) and check_bss_range(report, eor_va)):
                            continue
                        own_va: Optional[int] = None
                        for back in range(idx - 1, max(-1, idx - 6), -1):
                            bi = setter_insns[back]
                            if bi.mnemonic in ("str", "str.w"):
                                for pback in range(back - 1, max(-1, back - 8), -1):
                                    pbi = setter_insns[pback]
                                    if pbi.address in setter_pic and check_bss_range(report, setter_pic[pbi.address]):
                                        cand_own = setter_pic[pbi.address]
                                        if cand_own != other_va and cand_own != eor_va:
                                            own_va = cand_own
                                            break
                                if own_va is not None:
                                    break
                        if own_va is not None:
                            color_tuples.append((win[0].address, own_va, other_va, eor_va))
                            break
            for i in range(len(color_tuples)):
                a_addr, a_own, a_other, a_eor = color_tuples[i]
                for j in range(i + 1, len(color_tuples)):
                    b_addr, b_own, b_other, b_eor = color_tuples[j]
                    if a_other == b_own and b_other == a_own and a_eor == b_eor:
                        if a_addr < b_addr:
                            fgx_var = fgx_var or a_own
                            bgx_var = bgx_var or b_own
                        else:
                            fgx_var = fgx_var or b_own
                            bgx_var = bgx_var or a_own
                        eorx_var = eorx_var or a_eor
                        break
                if fgx_var is not None and bgx_var is not None and eorx_var is not None:
                    break

    return pgd_ptr_var, fgx_var, bgx_var, eorx_var, mt_disp_update_addr, pixel_format, bpp


def _discover_text_font_scale_immediate(
    report: AnalysisReport,
    addr_space: AddressSpace,
    disasm: DisassemblerBackend,
    printf_addr: Optional[int],
) -> Optional[int]:
    if printf_addr is None or printf_addr not in report.functions:
        return None
    fn = report.functions[printf_addr]
    scan_len = max(fn.size if fn.size >= 24 else 64, 64)
    insns = _linear_thumb_insns(addr_space, disasm, printf_addr, scan_len)
    last_imm: Optional[int] = None
    for ins in insns:
        mn = ins.mnemonic
        op = ins.op_str.strip()
        if mn in ("movs", "mov", "mov.w") and op.startswith("r0,"):
            m = re.match(r"^r0,\s*#(0x[0-9a-fA-F]+|\d+)$", op)
            last_imm = int(m.group(1), 0) if m else None
            continue
        if mn in ("bl", "blx"):
            if last_imm is not None and 1 <= last_imm <= 4:
                return last_imm
            last_imm = None
            continue
        if mn.startswith(("ldr", "pop", "add", "sub", "and", "orr", "eor", "lsl", "lsr", "asr", "mul")) and op.startswith("r0,"):
            last_imm = None
    return None


def _discover_text_font_scale(
    report: AnalysisReport,
    addr_space: AddressSpace,
    disasm: DisassemblerBackend,
    printf_addr: Optional[int],
) -> int:
    found = _discover_text_font_scale_immediate(report, addr_space, disasm, printf_addr)
    return found if found is not None else 2


def _text_call_chain(report: AnalysisReport, start_va: int, depth: int = 4) -> Set[int]:
    seen: Set[int] = set()
    queue: Deque[Tuple[int, int]] = deque([(start_va, 0)])
    while queue:
        va, d = queue.popleft()
        if va in seen or d > depth:
            continue
        seen.add(va)
        fn = report.functions.get(va)
        if fn is None:
            continue
        for callee in fn.callees:
            if callee not in seen and callee in report.functions:
                queue.append((callee, d + 1))
    return seen


def _collect_global_shift_immediates(
    insns: List[Any],
    refs: List[Tuple[int, int]],
    targets: Tuple[int, int],
) -> Dict[int, List[int]]:
    shifts: Dict[int, List[int]] = {targets[0]: [], targets[1]: []}
    by_addr = {ins.address: idx for idx, ins in enumerate(insns)}
    for ref_addr, global_addr in refs:
        if global_addr not in shifts:
            continue
        idx = by_addr.get(ref_addr)
        if idx is None:
            continue
        add_reg = insns[idx].op_str.split(",")[0].strip()
        if not re.match(r"^r\d+$", add_reg):
            continue
        load_reg: Optional[str] = None
        for j in range(idx + 1, min(len(insns), idx + 16)):
            ins = insns[j]
            mn = ins.mnemonic
            op = ins.op_str.strip()
            if mn in ("bl", "blx", "b", "b.w", "cbz", "cbnz") or _block_is_cond_branch(mn):
                break
            if load_reg is None:
                if mn in ("ldr", "ldr.w"):
                    m = re.match(r"^(r\d+),\s*\[(r\d+)(?:,\s*#\d+)?\]$", op)
                    if m and m.group(2) == add_reg:
                        load_reg = m.group(1)
                continue
            parts = [p.strip() for p in op.split(",")]
            if mn in ("lsls", "lsl.w", "lsl"):
                if len(parts) == 2 and parts[0] == load_reg and parts[1].startswith("#"):
                    try:
                        shifts[global_addr].append(int(parts[1][1:], 0))
                    except ValueError:
                        pass
                    break
                if len(parts) == 3 and parts[1] == load_reg and parts[2].startswith("#"):
                    try:
                        shifts[global_addr].append(int(parts[2][1:], 0))
                    except ValueError:
                        pass
                    break
            if parts and parts[0] == load_reg and mn not in ("cmp", "cmp.w", "tst", "teq"):
                load_reg = None
    return shifts


def _discover_video_cursor_and_metrics(
    report: AnalysisReport,
    addr_space: AddressSpace,
    disasm: DisassemblerBackend,
    printf_addr: Optional[int],
    cursor_addr: Optional[int],
) -> Tuple[bool, bool, int]:
    immediate_scale = _discover_text_font_scale_immediate(report, addr_space, disasm, printf_addr)
    fallback_scale: Optional[int] = None
    pixel_xy = False
    row_col = False
    if cursor_addr is not None and cursor_addr in report.functions:
        cfn = report.functions[cursor_addr]
        c_insns = _linear_thumb_insns(addr_space, disasm, cursor_addr, min(cfn.size, 96))
        bl_count = sum(1 for ins in c_insns if ins.mnemonic in ("bl", "blx"))
        pixel_xy = bl_count >= 2
        if not pixel_xy and printf_addr is not None:
            try:
                ops, _snapshots = analyze_function_dataflow(cursor_addr, report, addr_space, disasm)
            except Exception:
                ops = []
            g_r0 = next(
                (op.addr for op in ops if op.kind == "write" and op.size == 4 and op.src_reg == "r0"),
                None,
            )
            g_r1 = next(
                (op.addr for op in ops if op.kind == "write" and op.size == 4 and op.src_reg == "r1"),
                None,
            )
            if g_r0 is not None and g_r1 is not None and g_r0 != g_r1:
                chain = _text_call_chain(report, printf_addr, depth=4)
                for va in sorted(chain):
                    fn = report.functions.get(va)
                    if fn is None or fn.isa != InstructionSet.THUMB or fn.size <= 0 or fn.size > 2400:
                        continue
                    insns = _linear_thumb_insns(addr_space, disasm, va, fn.size)
                    refs = [
                        (ia, ga)
                        for ia, ga in _resolve_pc_relative_globals(addr_space, insns)
                        if ga in (g_r0, g_r1)
                    ]
                    if not refs:
                        continue
                    shifts = _collect_global_shift_immediates(insns, refs, (g_r0, g_r1))
                    if not shifts[g_r0] or not shifts[g_r1]:
                        continue
                    s0 = min(shifts[g_r0])
                    s1 = min(shifts[g_r1])
                    if s0 < s1:
                        row_col = False
                    elif s1 < s0:
                        row_col = True
                    min_shift = min(s0, s1)
                    if 3 <= min_shift <= 5:
                        fallback_scale = 1 << (min_shift - 3)
                    break
    scale = immediate_scale if immediate_scale is not None else (fallback_scale if fallback_scale is not None else 2)
    return pixel_xy, row_col, scale


def _prompt_mode_value(
    text: str,
    fastboot_value: int,
    recovery_value: int,
    normal_value: int,
) -> Optional[int]:
    low = text.lower()
    if "fastboot" in low:
        return fastboot_value
    if "recovery" in low:
        return recovery_value
    if "system" in low or "normal" in low:
        return normal_value
    return None


def _cfg_insn_successors(ins: Any, next_addr: Optional[int], by_addr: Dict[int, Any]) -> List[int]:
    mn = ins.mnemonic
    op = ins.op_str
    tgt = _branch_target(op)
    if mn in ("cbz", "cbnz") or _block_is_cond_branch(mn):
        succs: List[int] = []
        if next_addr is not None:
            succs.append(next_addr)
        if tgt is not None and tgt in by_addr:
            succs.append(tgt)
        return succs
    if mn in ("b", "b.w"):
        return [tgt] if tgt is not None and tgt in by_addr else []
    if _block_ends_flow(mn, op):
        return []
    return [next_addr] if next_addr is not None else []


def _collect_key_press_branches(
    insns: List[Any],
    key_detect_addr: int,
) -> Tuple[Dict[int, Tuple[int, int]], Dict[int, int]]:
    by_addr = {ins.address: ins for ins in insns}
    records: Dict[int, Tuple[int, int]] = {}
    branch_pressed: Dict[int, int] = {}
    n = len(insns)
    for idx, ins in enumerate(insns):
        if ins.mnemonic not in ("ldrh", "ldrh.w"):
            continue
        m = re.match(r"^(r\d+),\s*\[(r\d+)(?:,\s*#(0x[0-9a-fA-F]+|\d+))?\]$", ins.op_str.strip())
        if not m:
            continue
        dst = m.group(1)
        off = int(m.group(3), 0) if m.group(3) else 0
        call_idx: Optional[int] = None
        for j in range(idx + 1, min(n, idx + 6)):
            cand = insns[j]
            if cand.address - ins.address > 12:
                break
            if cand.mnemonic in ("bl", "blx"):
                if _branch_target(cand.op_str) == key_detect_addr:
                    call_idx = j
                break
            if _block_is_cond_branch(cand.mnemonic) or cand.mnemonic in ("b", "b.w", "cbz", "cbnz"):
                break
        if call_idx is None:
            continue
        cmp_idx: Optional[int] = None
        for j in range(call_idx + 1, min(n, call_idx + 4)):
            cand = insns[j]
            if cand.mnemonic in ("cmp", "cmp.w"):
                mo = re.match(r"^(r\d+),\s*#0$", cand.op_str.strip())
                if mo and mo.group(1) in (dst, "r0"):
                    cmp_idx = j
                break
            if cand.mnemonic in ("bl", "blx", "b", "b.w"):
                break
        if cmp_idx is None or cmp_idx + 1 >= n:
            continue
        br = insns[cmp_idx + 1]
        bn = br.mnemonic
        tgt = _branch_target(br.op_str)
        next_addr = insns[cmp_idx + 2].address if cmp_idx + 2 < n else None
        pressed: Optional[int] = None
        if bn in ("beq", "cbz"):
            pressed = next_addr
        elif bn in ("bne", "cbnz"):
            pressed = tgt if tgt is not None and tgt in by_addr else None
        if pressed is None or pressed not in by_addr:
            continue
        records.setdefault(off, (pressed, br.address))
        branch_pressed[br.address] = pressed
    return records, branch_pressed


def _trace_stored_constants(
    starts: List[int],
    insns: List[Any],
    by_addr: Dict[int, Any],
    addr_space: AddressSpace,
    pressed_only_branches: Dict[int, int],
) -> Set[int]:
    idx_by_addr = {ins.address: i for i, ins in enumerate(insns)}
    found: Set[int] = set()
    queue: Deque[Tuple[int, Tuple[Tuple[str, int], ...]]] = deque()
    for s in starts:
        if s in by_addr:
            queue.append((s, ()))
    visited: Set[Tuple[int, Tuple[Tuple[str, int], ...]]] = set()
    steps = 0
    while queue and steps < 6000:
        pc, state = queue.popleft()
        key = (pc, state)
        if key in visited:
            continue
        visited.add(key)
        steps += 1
        ins = by_addr.get(pc)
        if ins is None:
            continue
        regs = dict(state)
        mn = ins.mnemonic
        op = ins.op_str.strip()
        idx = idx_by_addr[pc]
        next_addr = insns[idx + 1].address if idx + 1 < len(insns) else None
        stop_here = False
        if mn in ("str", "str.w", "strb", "strb.w", "strh", "strh.w"):
            ms = re.match(r"^(r\d+),\s*\[(r\d+|sp)", op)
            if ms and ms.group(2) != "sp":
                v = regs.get(ms.group(1))
                if v is not None and 0 <= v <= 0xFFFF:
                    found.add(v)
                    stop_here = True
        elif mn in ("movs", "mov", "mov.w"):
            mi = re.match(r"^(r\d+),\s*#(0x[0-9a-fA-F]+|\d+)$", op)
            mr = re.match(r"^(r\d+),\s*(r\d+)$", op)
            if mi:
                regs[mi.group(1)] = int(mi.group(2), 0) & 0xFFFFFFFF
            elif mr:
                src = regs.get(mr.group(2))
                if src is not None:
                    regs[mr.group(1)] = src
                else:
                    regs.pop(mr.group(1), None)
        elif mn == "movw":
            mi = re.match(r"^(r\d+),\s*#(0x[0-9a-fA-F]+|\d+)$", op)
            if mi:
                regs[mi.group(1)] = int(mi.group(2), 0) & 0xFFFF
        elif mn in ("ldr", "ldr.w", "ldrb", "ldrh", "ldrb.w", "ldrh.w") and "[pc" in op:
            ml = re.match(r"^(r\d+),\s*\[pc(?:,\s*#(-?0x[0-9a-fA-F]+|-?\d+))?\]$", op)
            if ml:
                imm = int(ml.group(2), 0) if ml.group(2) else 0
                pc_base = ((pc + 4) & ~3) + imm
                val = addr_space.read_u32(pc_base)
                if val is not None:
                    regs[ml.group(1)] = val
                else:
                    regs.pop(ml.group(1), None)
        elif mn in ("bl", "blx"):
            for r in ("r0", "r1", "r2", "r3", "r12"):
                regs.pop(r, None)
        elif mn == "ldrd":
            for rr in re.findall(r"r\d+", op):
                regs.pop(rr, None)
        elif mn in ("pop", "pop.w"):
            for rr in re.findall(r"r\d+", op):
                regs.pop(rr, None)
        elif (
            op
            and mn not in ("cmp", "cmp.w", "cmn", "tst", "teq", "push", "push.w", "nop", "dmb", "dsb", "isb", "svc", "bkpt", "udf", "it", "itt", "ite", "itte", "iten", "itee")
            and not mn.startswith(("b", "cb", "tb"))
        ):
            first = op.split(",")[0].strip()
            if re.match(r"^r\d+$", first):
                regs.pop(first, None)
            if mn.startswith("ldm"):
                for rr in re.findall(r"r\d+", op.split(",", 1)[1] if "," in op else ""):
                    regs.pop(rr, None)
        if stop_here:
            succs = []
        elif pc in pressed_only_branches:
            succs = [pressed_only_branches[pc]]
        else:
            succs = _cfg_insn_successors(ins, next_addr, by_addr)
        new_state = tuple(sorted(regs.items()))
        for s in succs:
            if s not in by_addr:
                continue
            nk = (s, new_state)
            if nk not in visited:
                queue.append(nk)
    return found


def _find_volume_key_directions(
    report: AnalysisReport,
    addr_space: AddressSpace,
    disasm: DisassemblerBackend,
    key_detect_addr: Optional[int],
    fastboot_value: int,
    recovery_value: int,
    normal_value: int,
) -> Optional[Tuple[int, int]]:
    if key_detect_addr is None:
        return None
    up_re = re.compile(r"volume[\s_-]*up", re.IGNORECASE)
    down_re = re.compile(r"volume[\s_-]*down", re.IGNORECASE)
    for va, fn in report.functions.items():
        if fn.isa != InstructionSet.THUMB or fn.size <= 0:
            continue
        up_text = next((s for s in fn.string_refs if up_re.search(s)), None)
        down_text = next((s for s in fn.string_refs if down_re.search(s)), None)
        if not up_text or not down_text:
            continue
        up_mode = _prompt_mode_value(up_text, fastboot_value, recovery_value, normal_value)
        down_mode = _prompt_mode_value(down_text, fastboot_value, recovery_value, normal_value)
        if up_mode is None or down_mode is None or up_mode == down_mode:
            continue
        insns = decode_cfg_function(va, report, addr_space, disasm)
        if len(insns) < 6:
            continue
        by_addr = {ins.address: ins for ins in insns}
        records, branch_pressed = _collect_key_press_branches(insns, key_detect_addr)
        if not records:
            continue
        up_candidates: Set[int] = set()
        down_candidates: Set[int] = set()
        for off, (pressed_addr, _branch_addr) in records.items():
            vals = _trace_stored_constants([pressed_addr], insns, by_addr, addr_space, branch_pressed)
            if up_mode in vals and down_mode not in vals:
                up_candidates.add(off)
            if down_mode in vals and up_mode not in vals:
                down_candidates.add(off)
        if len(up_candidates) == 1 and len(down_candidates) == 1 and up_candidates != down_candidates:
            return (next(iter(up_candidates)), next(iter(down_candidates)))
    return None


def _is_samsung_sboot(report: AnalysisReport) -> bool:
    for se in report.strings:
        if "samsung s-boot" in se.value.lower():
            return True
    return False


def _find_samsung_font_table(addr_space: AddressSpace) -> Optional[int]:
    glyph = bytes.fromhex("0000183c3c3c18181800181800000000")
    payload = addr_space.payload
    pos = payload.find(glyph)
    while pos >= 0:
        if pos >= 0x210:
            base = pos - 0x210
            base_va = addr_space.base_address + base
            if addr_space.va_to_file_offset(base_va) is not None:
                return base_va
        pos = payload.find(glyph, pos + 1)
    return None


def _find_samsung_keymask_function(
    report: AnalysisReport,
    addr_space: AddressSpace,
    disasm: DisassemblerBackend,
    boot_select_va: Optional[int],
) -> Optional[int]:
    if boot_select_va is None or boot_select_va not in report.functions:
        return None
    bfn = report.functions[boot_select_va]
    insns = _linear_thumb_insns(addr_space, disasm, boot_select_va, bfn.size)
    seen: Set[int] = set()
    for ins in insns:
        if ins.mnemonic not in ("bl", "blx"):
            continue
        tgt = _branch_target(ins.op_str)
        if tgt is None or tgt in seen or tgt not in report.functions:
            continue
        seen.add(tgt)
        cfn = report.functions[tgt]
        if cfn.isa != InstructionSet.THUMB or cfn.size > 0x200:
            continue
        cins = _linear_thumb_insns(addr_space, disasm, tgt, cfn.size)
        if not cins:
            continue
        has_1001 = any(i.mnemonic == "movt" and "#0x1001" in i.op_str.lower() for i in cins)
        has_tst = any(i.mnemonic == "tst" for i in cins)
        has_lsl = any(i.mnemonic.startswith("lsl") for i in cins)
        if has_1001 and has_tst and has_lsl:
            return tgt
    return None


def discover_direct_menu_hook(
    report: AnalysisReport,
    addr_space: AddressSpace,
    disasm: DisassemblerBackend,
    boot_select_va: Optional[int] = None,
    app_init_va: Optional[int] = None,
    storage_va: Optional[int] = None,
) -> Optional[ModernHookInfo]:
    if not _is_samsung_sboot(report):
        return None
    role_map = {f.role: f for f in report.subsystem_findings}
    if boot_select_va is None and "boot_mode_select" in role_map:
        boot_select_va = role_map["boot_mode_select"].address
    if app_init_va is None and "boot_app_init" in role_map:
        app_init_va = role_map["boot_app_init"].address
    if storage_va is None and "boot_linux_from_storage" in role_map:
        storage_va = role_map["boot_linux_from_storage"].address
    if app_init_va is None or app_init_va not in report.functions or storage_va is None:
        return None
    fn = report.functions[app_init_va]
    insns = _linear_thumb_insns(addr_space, disasm, app_init_va, fn.size)
    if not insns:
        return None
    has_fastboot_cmp = any(
        i.mnemonic in ("cmp", "cmp.w") and i.op_str.replace(" ", "").lower().endswith(",#0x63")
        for i in insns
    )
    if not has_fastboot_cmp:
        return None
    for ins in insns:
        if ins.mnemonic not in ("bl", "blx") or ins.size != 4:
            continue
        if _branch_target(ins.op_str) != storage_va:
            continue
        raw = addr_space.read_bytes(ins.address, 4)
        if raw is None or len(raw) != 4:
            continue
        return ModernHookInfo(
            function_addr=app_init_va,
            function_name=fn.name,
            site_addr=ins.address,
            original_bytes=raw,
            original_instruction=f"{ins.mnemonic} {ins.op_str}".strip(),
            target_addr=storage_va,
            target_name="boot_linux_from_storage",
            hook_kind="boot_app_init_storage_call",
        )
    return None


def _discover_samsung_direct_primitives(
    report: AnalysisReport,
    addr_space: AddressSpace,
    disasm: DisassemblerBackend,
) -> Optional[ModernTextMenuPrimitives]:
    if not _is_samsung_sboot(report):
        return None
    role_map = {f.role: f for f in report.subsystem_findings}
    boot_select_va = role_map["boot_mode_select"].address if "boot_mode_select" in role_map else None
    app_init_va = role_map["boot_app_init"].address if "boot_app_init" in role_map else None
    storage_va = role_map["boot_linux_from_storage"].address if "boot_linux_from_storage" in role_map else None
    if boot_select_va is None or app_init_va is None or storage_va is None:
        return None
    hook = discover_direct_menu_hook(
        report, addr_space, disasm, boot_select_va=boot_select_va, app_init_va=app_init_va, storage_va=storage_va
    )
    if hook is None:
        return None
    bm = discover_modern_boot_mode_variable(
        report, addr_space, disasm, boot_select_va=boot_select_va, app_init_va=app_init_va, storage_loader_va=storage_va
    )
    if bm is None or bm.variable_address is None:
        return None
    printf_addr, clear_addr, cursor_addr = _find_video_primitives(report, addr_space, disasm)
    if clear_addr is None or clear_addr not in report.functions:
        return None
    fb_info_ptr_var = None
    cins = _linear_thumb_insns(addr_space, disasm, clear_addr, report.functions[clear_addr].size)
    for _ia, tgt in _resolve_pc_relative_globals(addr_space, cins):
        if check_bss_range(report, tgt):
            fb_info_ptr_var = tgt
            break
    if fb_info_ptr_var is None:
        return None
    font_va = _find_samsung_font_table(addr_space)
    if font_va is None:
        return None
    keymask_va = _find_samsung_keymask_function(report, addr_space, disasm, boot_select_va)
    if keymask_va is None:
        return None
    wdt_restart = _find_wdt_restart_function(report, addr_space, disasm)
    if wdt_restart is None:
        return None
    wdt_disable, _wdt_mode_guess = _find_wdt_disable_function(report, addr_space, disasm)
    delay_va = _find_delay_ms_function(
        report, addr_space, disasm, boot_select_va, role_map["key_detect"].address if "key_detect" in role_map else None
    )
    if delay_va is None:
        return None
    prim = ModernTextMenuPrimitives()
    prim.supported = True
    prim.hook = hook
    prim.boot_select_va = boot_select_va
    prim.boot_select_name = role_map["boot_mode_select"].function_name
    prim.boot_app_init_va = app_init_va
    prim.storage_loader_va = storage_va
    prim.video_printf_addr = printf_addr
    prim.video_clear_addr = clear_addr
    prim.video_set_cursor_addr = cursor_addr
    prim.backlight_on_addr = None
    prim.mt_disp_update_addr = None
    if cins and cins[-1].mnemonic in ("b", "b.w"):
        tail_tgt = _branch_target(cins[-1].op_str)
        if tail_tgt is not None and tail_tgt != clear_addr:
            prim.mt_disp_update_addr = tail_tgt
    prim.display_set_backlight_addr = _find_display_set_backlight(report, addr_space, disasm)
    prim.wdt_restart_addr = wdt_restart
    prim.wdt_disable_addr = wdt_disable
    prim.wdt_mode_reg = 0x10007000
    prim.pgd_ptr_var = fb_info_ptr_var
    prim.fgx_var = None
    prim.bgx_var = None
    prim.eorx_var = None
    prim.pixel_format = "ARGB8888"
    prim.bpp = 4
    prim.cursor_is_pixel_xy = True
    prim.cursor_is_row_col = False
    prim.text_font_scale = 2
    prim.key_detect_addr = role_map["key_detect"].address if "key_detect" in role_map else None
    prim.key_struct_addr = None
    prim.key_up_offset = None
    prim.key_down_offset = None
    prim.key_power_offset = None
    prim.delay_ms_addr = delay_va
    prim.g_boot_mode_addr = bm.variable_address
    prim.fastboot_value = 0x63
    prim.recovery_value = 2
    prim.normal_value = 0
    prim.fb_direct_text = True
    prim.font_table_addr = font_va
    prim.keymask_addr = keymask_va
    prim.keymask_up_bit = 2
    prim.keymask_down_bit = 1
    prim.keymask_power_bit = 8
    prim.wrapper_call_addr = storage_va
    prim.display_backlight_level = 0x03FF
    prim.notes.append(
        f"Samsung S-Boot direct framebuffer profile: fb_info ptr var 0x{fb_info_ptr_var:08x}, font 0x{font_va:08x}, keymask 0x{keymask_va:08x}."
    )
    prim.notes.append(
        f"Boot hook at 0x{hook.site_addr:08x} wraps the boot_linux_from_storage call; menu runs only when g_boot_mode is NORMAL."
    )
    return prim


def discover_modern_text_menu_primitives(
    report: AnalysisReport,
    addr_space: AddressSpace,
    disasm: DisassemblerBackend,
) -> ModernTextMenuPrimitives:
    direct = _discover_samsung_direct_primitives(report, addr_space, disasm)
    if direct is not None and direct.supported:
        return direct
    prim = ModernTextMenuPrimitives()
    role_map = {f.role: f for f in report.subsystem_findings}
    boot_select_va = role_map["boot_mode_select"].address if "boot_mode_select" in role_map else None
    app_init_va = role_map["boot_app_init"].address if "boot_app_init" in role_map else None
    storage_va = role_map["boot_linux_from_storage"].address if "boot_linux_from_storage" in role_map else None
    prim.boot_select_va = boot_select_va
    prim.boot_select_name = role_map["boot_mode_select"].function_name if "boot_mode_select" in role_map else None
    prim.boot_app_init_va = app_init_va
    prim.storage_loader_va = storage_va

    if not is_modern_oppo_lk(report):
        prim.errors.append("Image does not match the modern MediaTek/OPPO boot flow profile.")
        return prim

    bm = discover_modern_boot_mode_variable(
        report,
        addr_space,
        disasm,
        boot_select_va=boot_select_va,
        app_init_va=app_init_va,
        storage_loader_va=storage_va,
    )
    if bm is None or bm.variable_address is None:
        prim.errors.append("Modern g_boot_mode storage variable could not be resolved.")
    else:
        prim.g_boot_mode_addr = bm.variable_address
        if bm.fastboot_value is not None:
            prim.fastboot_value = bm.fastboot_value
        if bm.recovery_value is not None:
            prim.recovery_value = bm.recovery_value

    hook = discover_modern_hook(
        report,
        addr_space,
        disasm,
        boot_select_va=boot_select_va,
        app_init_va=app_init_va,
        g_boot_mode_addr=prim.g_boot_mode_addr,
        fastboot_value=prim.fastboot_value,
    )
    if hook is None:
        prim.errors.append("Modern boot app dispatch hook (g_boot_mode fastboot check) not found.")
        return prim
    prim.hook = hook

    printf_addr, clear_addr, cursor_addr = _find_video_primitives(report, addr_space, disasm)
    prim.video_printf_addr = printf_addr
    prim.video_clear_addr = clear_addr
    prim.video_set_cursor_addr = cursor_addr
    (
        prim.cursor_is_pixel_xy,
        prim.cursor_is_row_col,
        prim.text_font_scale,
    ) = _discover_video_cursor_and_metrics(report, addr_space, disasm, printf_addr, cursor_addr)
    if printf_addr is None or clear_addr is None or cursor_addr is None:
        prim.errors.append("Framebuffer text output primitives (video_printf / clear / cursor) not verified.")

    prim.backlight_on_addr = _find_backlight_on(report)
    prim.display_set_backlight_addr = _find_display_set_backlight(report, addr_space, disasm)

    signature_key_va: Optional[int] = None
    for va, fn in report.functions.items():
        if fn.isa != InstructionSet.THUMB:
            continue
        lows = [s.lower() for s in fn.string_refs]
        if any("key %d is pressed" in s for s in lows):
            signature_key_va = va
            break
    if signature_key_va is not None:
        key_detect_va = signature_key_va
    else:
        key_detect_va = role_map["key_detect"].address if "key_detect" in role_map else None
        if key_detect_va is None:
            for va, fn in report.functions.items():
                if any("mtk detect key" in s.lower() or "key %d is pressed" in s.lower() for s in fn.string_refs):
                    key_detect_va = va
                    break
    prim.key_detect_addr = key_detect_va
    if key_detect_va is None:
        prim.errors.append("Hardware key detection routine not verified.")

    prim.wdt_restart_addr = _find_wdt_restart_function(report, addr_space, disasm)
    if prim.wdt_restart_addr is None:
        prim.errors.append("Watchdog restart/pet routine not verified.")
    prim.wdt_disable_addr, prim.wdt_mode_reg = _find_wdt_disable_function(report, addr_space, disasm)
    (
        prim.pgd_ptr_var,
        prim.fgx_var,
        prim.bgx_var,
        prim.eorx_var,
        prim.mt_disp_update_addr,
        prim.pixel_format,
        prim.bpp,
    ) = _discover_cfb_console_32bit_globals(report, addr_space, disasm, printf_addr and clear_addr, cursor_addr)
    prim.delay_ms_addr = _find_delay_ms_function(
        report, addr_space, disasm, boot_select_va, key_detect_va
    )
    if prim.delay_ms_addr is None:
        prim.errors.append("Millisecond delay routine used by the key debounce loop not verified.")

    if key_detect_va is None:
        pass
    else:
        key_struct, key_up, key_down = _find_key_struct_and_offsets(
            report, addr_space, disasm, boot_select_va, key_detect_va
        )
        prim.key_struct_addr = key_struct
        prim.key_up_offset = key_up
        prim.key_down_offset = key_down
        volume_dirs = _find_volume_key_directions(
            report,
            addr_space,
            disasm,
            key_detect_va,
            prim.fastboot_value,
            prim.recovery_value,
            prim.normal_value,
        )
        if volume_dirs is not None and key_struct is not None:
            prim.key_up_offset = volume_dirs[0]
            prim.key_down_offset = volume_dirs[1]
        prim.key_power_offset = _find_key_power_offset(
            report, addr_space, disasm, key_detect_va, key_struct
        )
        if key_struct is None or key_up is None or key_down is None or prim.key_power_offset is None:
            prim.errors.append("Volume key map offsets/pointer could not be resolved.")

    prim.supported = len(prim.errors) == 0
    if prim.supported:
        prim.notes.append(
            f"Modern boot app 0x{(app_init_va or 0):08x} checks g_boot_mode at 0x{hook.site_addr:08x}; "
            f"the injected menu runs only when g_boot_mode is NORMAL and preserves non-normal modes."
        )
        prim.notes.append(
            f"Menu writes g_boot_mode at 0x{(prim.g_boot_mode_addr or 0):08x}: "
            f"Recovery={prim.recovery_value}, Fastboot=0x{prim.fastboot_value:x}, Normal={prim.normal_value}."
        )
        prim.notes.append(
            f"Menu controls: offset 0x{prim.key_down_offset:x} (VOL-) moves next, "
            f"offset 0x{prim.key_power_offset:x} (POWER) confirms selection, "
            f"offset 0x{prim.key_up_offset:x} (VOL+, when non-zero) moves previous."
        )
        if prim.display_set_backlight_addr is not None:
            prim.notes.append(
                f"Display backlight boost enabled via 0x{prim.display_set_backlight_addr:08x}(0x0fff)."
            )
        if prim.wdt_disable_addr is not None:
            prim.notes.append(
                f"Watchdog protection: disables AP WDT via 0x{prim.wdt_disable_addr:08x} during menu wait, "
                f"pets via 0x{(prim.wdt_restart_addr or 0):08x} on every loop iteration, and restores WDT mode on exit."
            )
        if prim.vivid_ui_ready:
            prim.notes.append(
                f"True 32-bit {prim.pixel_format} vivid UI enabled (pGD=0x{prim.pgd_ptr_var:08x}, "
                f"fgx=0x{prim.fgx_var:08x}, bgx=0x{prim.bgx_var:08x}, eorx=0x{prim.eorx_var:08x})."
            )
    return prim


def _scan_code_pc_refs(
    report: AnalysisReport,
    addr_space: AddressSpace,
    disasm: DisassemblerBackend,
    targets: Set[int],
) -> List[Tuple[int, int]]:
    if not targets:
        return []
    base = addr_space.base_address
    payload = addr_space.payload
    lo, hi = _payload_code_scan_bounds(report, addr_space)
    lo = max(0, lo)
    hi = min(len(payload), hi)
    results: List[Tuple[int, int]] = []
    for off in range(lo, max(lo, hi - 4), 2):
        hw1 = payload[off] | (payload[off + 1] << 8)
        if (hw1 & 0xFF00) != 0x4400:
            continue
        if ((hw1 >> 3) & 0xF) != 0xF:
            continue
        add_addr = base + off
        add_rd = ((hw1 >> 4) & 8) | (hw1 & 7)
        if add_rd > 7:
            continue
        for back in range(2, 20, 2):
            start_off = off - back
            if start_off < lo or start_off < 0:
                continue
            raw = payload[start_off : off + 2]
            insns = list(disasm.disasm_range(raw, base + start_off, InstructionSet.THUMB, detail=False))
            if not insns or insns[-1].address != add_addr:
                continue
            last = insns[-1]
            if last.mnemonic not in ("add", "adds"):
                continue
            if last.op_str.strip() != f"r{add_rd}, pc":
                continue
            litval: Optional[int] = None
            for insn in insns[:-1]:
                if insn.mnemonic not in ("ldr", "ldr.w") or "[pc" not in insn.op_str:
                    continue
                m = _LDR_PC_RE.match(insn.op_str.strip())
                if not m or m.group(1) != f"r{add_rd}":
                    continue
                w = int(m.group(2), 0) if m.group(2) else 0
                lit = ((insn.address + 4) & ~3) + w
                litval = addr_space.read_u32(lit)
            if litval is not None:
                tgt = (litval + add_addr + 4) & 0xFFFFFFFF
                if tgt in targets:
                    results.append((add_addr, tgt))
                break
    return results


def _cfg_reaches_address(
    start_va: int,
    target_va: int,
    code_lo: int,
    code_hi: int,
    addr_space: AddressSpace,
    disasm: DisassemblerBackend,
) -> bool:
    if start_va < code_lo or start_va >= code_hi:
        return False
    max_span = min(0x1000, code_hi - start_va)
    queue: Deque[int] = deque([start_va])
    seen_blocks: Set[int] = set()
    decoded: Set[int] = set()
    while queue:
        block = queue.popleft()
        if block in seen_blocks or block < start_va or block >= start_va + max_span:
            continue
        seen_blocks.add(block)
        cur = block
        while cur < start_va + max_span and cur not in decoded:
            decoded.add(cur)
            if cur == target_va:
                return True
            raw = addr_space.read_bytes(cur, 4)
            if not raw:
                break
            insns = list(disasm.disasm_range(raw, cur, InstructionSet.THUMB, detail=False, count=1))
            if not insns:
                break
            ins = insns[0]
            mn = ins.mnemonic
            op = ins.op_str
            nxt = cur + ins.size
            if mn in ("bl", "blx"):
                cur = nxt
                continue
            if mn in ("cbz", "cbnz"):
                tgt = _branch_target(op)
                if tgt is not None and start_va <= tgt < start_va + max_span and tgt not in decoded:
                    queue.append(tgt)
                cur = nxt
                continue
            if mn in ("tbb", "tbh"):
                break
            if mn.startswith("b") and not mn.startswith(("bic", "bfi", "bfc")):
                cond = mn not in ("b", "b.w")
                tgt = _branch_target(op)
                if tgt is not None and start_va <= tgt < start_va + max_span and tgt not in decoded:
                    queue.append(tgt)
                if cond:
                    cur = nxt
                    continue
                break
            if (
                mn in ("bx", "bx.w")
                or (mn in ("pop", "pop.w") and "pc" in op)
                or (mn in ("ldr", "ldr.w") and op.startswith("pc,"))
            ):
                break
            cur = nxt
    return False


def _find_function_start_for_address(
    ref_addr: int,
    report: AnalysisReport,
    addr_space: AddressSpace,
    disasm: DisassemblerBackend,
) -> Optional[int]:
    base = addr_space.base_address
    lo_off, hi_off = _payload_code_scan_bounds(report, addr_space)
    code_lo = base + max(0, lo_off)
    code_hi = base + min(len(addr_space.payload), hi_off)
    lower = max(code_lo, ref_addr - 0x800)
    for cand in range((ref_addr - 2) & ~1, lower - 1, -2):
        raw = addr_space.read_bytes(cand, 4)
        if not raw:
            continue
        insns = list(disasm.disasm_range(raw, cand, InstructionSet.THUMB, detail=False, count=1))
        if not insns:
            continue
        ins = insns[0]
        if ins.mnemonic not in ("push", "push.w", "stmdb", "stmfd") or "lr" not in ins.op_str:
            continue
        if _cfg_reaches_address(cand, ref_addr, code_lo, code_hi, addr_space, disasm):
            return cand
    return None


def find_modern_code_donors(
    report: AnalysisReport,
    addr_space: AddressSpace,
    disasm: DisassemblerBackend,
    min_size: int,
) -> List[CodeCave]:
    base = addr_space.base_address
    payload = addr_space.payload
    lo_off, hi_off = _payload_code_scan_bounds(report, addr_space)
    code_lo = base + max(0, lo_off)
    code_hi = base + min(len(payload), hi_off)
    donors: List[CodeCave] = []
    target_strings = {
        se.vaddr
        for se in report.strings
        if "select boot mode" in se.value.lower() and len(se.value) <= 200
    }
    if target_strings:
        refs = _scan_code_pc_refs(report, addr_space, disasm, target_strings)
        pointer_targets: Set[int] = set()
        for off in range(0, len(payload) - 4, 4):
            v = struct.unpack_from("<I", payload, off)[0]
            if (v & 1) and code_lo <= (v & ~1) < code_hi:
                pointer_targets.add(v & ~1)
        for fn in report.functions.values():
            if code_lo <= fn.address < code_hi:
                pointer_targets.add(fn.address)
        pointer_targets_sorted = sorted(pointer_targets)
        seen_starts: Set[int] = set()
        for ref_addr, _tgt in refs:
            start = _find_function_start_for_address(ref_addr, report, addr_space, disasm)
            if start is None or start in seen_starts:
                continue
            seen_starts.add(start)
            next_candidates = [t for t in pointer_targets_sorted if t > start]
            next_start = next_candidates[0] if next_candidates else code_hi
            size = next_start - start
            if size < min_size:
                continue
            foff = addr_space.va_to_file_offset(start)
            if foff is None:
                continue
            donors.append(
                CodeCave(
                    address=start,
                    file_offset=foff,
                    size=size,
                    fill_byte=0,
                    region_name="legacy unlock/menu helper code",
                )
            )
    if donors:
        donors.sort(key=lambda c: c.address)

    scan_lo = max(0, lo_off)
    scan_hi = min(len(payload), hi_off)
    branch_refs: List[Tuple[int, int]] = []
    for off in range(scan_lo, max(scan_lo, scan_hi - 4), 2):
        hw1 = struct.unpack_from("<H", payload, off)[0]
        if (hw1 & 0xF800) != 0xF000:
            continue
        hw2 = struct.unpack_from("<H", payload, off + 2)[0]
        if (hw2 & 0xD000) == 0xD000:
            pass
        elif (hw2 & 0xD000) == 0x8000:
            pass
        else:
            continue
        s_bit = (hw1 >> 10) & 1
        imm10 = hw1 & 0x3FF
        j1 = (hw2 >> 13) & 1
        j2 = (hw2 >> 11) & 1
        imm11 = hw2 & 0x7FF
        i1 = (~(j1 ^ s_bit)) & 1
        i2 = (~(j2 ^ s_bit)) & 1
        imm = (s_bit << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1)
        if imm & (1 << 24):
            imm -= 1 << 25
        src = base + off
        tgt = (src + 4 + imm) & 0xFFFFFFFF
        if code_lo <= tgt < code_hi:
            branch_refs.append((src, tgt))

    pointer_refs: List[Tuple[int, int]] = []
    for off in range(0, len(payload) - 4, 4):
        v = struct.unpack_from("<I", payload, off)[0]
        target = v & ~1
        if code_lo <= target < code_hi:
            pointer_refs.append((base + off, target))

    fn_starts = sorted(report.functions)
    diag_markers = (
        "no dump_reg for module",
        "init_mrdump_string_buf",
    )
    stub_prefix = b"\x00\x20\x70\x47"
    seen_donor_addrs: Set[int] = {c.address for c in donors}
    for marker in diag_markers:
        for va, fn in sorted(report.functions.items()):
            if va in seen_donor_addrs or fn.isa != InstructionSet.THUMB or (va & 3) != 0:
                continue
            if fn.size < min_size + 4:
                continue
            if not any(marker in s.lower() for s in fn.string_refs):
                continue
            prologue = _linear_thumb_insns(addr_space, disasm, va, min(fn.size, 4))
            if not prologue or prologue[0].mnemonic not in ("push", "push.w", "stmdb", "stmfd"):
                continue
            end = va + fn.size
            if any(va < start < end for start in fn_starts):
                continue
            mid_ptrs = [tgt for src, tgt in pointer_refs if va < tgt < end and not (va <= src < end)]
            safe_end = min(mid_ptrs) if mid_ptrs else end
            safe_end = safe_end & ~3
            safe_size = safe_end - va
            if safe_size < min_size + 4:
                continue
            if any(va < tgt < safe_end and not (va <= src < safe_end) for src, tgt in branch_refs):
                continue
            foff = addr_space.va_to_file_offset(va)
            if foff is None:
                continue
            seen_donor_addrs.add(va)
            donors.append(
                CodeCave(
                    address=va,
                    file_offset=foff,
                    size=safe_size,
                    fill_byte=0,
                    region_name="stub-guarded diagnostic dump helper",
                    entry_offset=len(stub_prefix),
                    prefix_bytes=stub_prefix,
                )
            )

    if donors:
        return donors

    def _has_preceding_terminator(target_va: int) -> bool:
        t_off = target_va - base
        if t_off < 4:
            return False
        candidates = [target_va]
        if struct.unpack_from("<H", payload, t_off - 2)[0] == 0xBF00 and t_off >= 6:
            candidates.append(target_va - 2)
        for end_va in candidates:
            eo = end_va - base
            ins2 = list(disasm.disasm_range(payload[eo - 2 : eo], end_va - 2, InstructionSet.THUMB, detail=False, count=1))
            if ins2 and ins2[0].size == 2:
                mn, op = ins2[0].mnemonic, ins2[0].op_str
                if mn in ("bx", "b", "udf") or (mn == "pop" and "pc" in op):
                    return True
            ins4 = list(disasm.disasm_range(payload[eo - 4 : eo], end_va - 4, InstructionSet.THUMB, detail=False, count=1))
            if ins4 and ins4[0].size == 4:
                mn, op = ins4[0].mnemonic, ins4[0].op_str
                if mn in ("b.w", "bx.w") or (mn == "pop.w" and "pc" in op):
                    return True
        return False

    fn_starts = sorted(report.functions)
    fallback: List[Tuple[int, int, int]] = []
    for va, fn in report.functions.items():
        if fn.isa != InstructionSet.THUMB or fn.size < min_size or fn.size > 0x4000:
            continue
        end = va + fn.size
        if fn.callers:
            continue
        if any(va < start < end for start in fn_starts):
            continue
        if any(va <= x.target_addr < end for x in report.xrefs):
            continue
        if any(va - 32 <= tgt < end and not (va <= src < end) for src, tgt in branch_refs):
            continue
        if any(va - 16 <= tgt < end and not (va <= src < end) for src, tgt in pointer_refs):
            continue
        if not _has_preceding_terminator(va):
            continue
        prologue = _linear_thumb_insns(addr_space, disasm, va, min(fn.size, 4))
        if not prologue:
            continue
        if prologue[0].mnemonic not in ("push", "push.w", "stmdb", "stmfd"):
            continue
        foff = addr_space.va_to_file_offset(va)
        if foff is None:
            continue
        fallback.append((0 if not fn.string_refs else 1, fn.size, va))
    fallback.sort()
    seen_fallback: Set[int] = set()
    for _has_str, size, va in fallback:
        if va in seen_fallback:
            continue
        seen_fallback.add(va)
        foff = addr_space.va_to_file_offset(va)
        if foff is None:
            continue
        donors.append(
            CodeCave(
                address=va,
                file_offset=foff,
                size=size,
                fill_byte=0,
                region_name="unreferenced dead code function",
            )
        )
    return donors


def find_preexisting_menu_hooks(
    report: AnalysisReport,
    addr_space: AddressSpace,
    disasm: DisassemblerBackend,
    prim: ModernTextMenuPrimitives,
) -> List[int]:
    code_ranges = [
        (rg.vaddr, rg.vaddr + rg.size)
        for rg in report.regions
        if rg.kind in (RegionKind.CODE_ARM, RegionKind.CODE_THUMB, RegionKind.CODE_MIXED, RegionKind.CODE_AARCH64)
    ]
    scan_funcs: List[int] = []
    if prim.boot_select_va is not None:
        scan_funcs.append(prim.boot_select_va)
    role_map = {f.role: f for f in report.subsystem_findings}
    for role in ("platform_init", "boot_mode_select"):
        if role in role_map and role_map[role].address not in scan_funcs:
            scan_funcs.append(role_map[role].address)
    keywords = (b"boot mode", b"boot menu", b"volume_up", b"volume_down", b"vol+", b"vol-")
    found: List[int] = []
    for fn_va in scan_funcs:
        fn = report.functions.get(fn_va)
        if fn is None or fn.isa != InstructionSet.THUMB:
            continue
        for ins in decode_cfg_function(fn_va, report, addr_space, disasm):
            if ins.mnemonic not in ("bl", "blx"):
                continue
            tgt = _branch_target(ins.op_str)
            if tgt is None or tgt in found:
                continue
            if any(lo <= tgt < hi for lo, hi in code_ranges):
                continue
            chunk = addr_space.read_bytes(tgt, 0x500)
            if not chunk or len(chunk) < 8:
                continue
            if not any(k in chunk.lower() for k in keywords):
                continue
            head = list(disasm.disasm_range(chunk[:8], tgt, InstructionSet.THUMB, detail=False, count=3))
            if not head or head[0].size != 2 or head[0].mnemonic not in ("push", "push.w", "movs", "mov", "sub", "b"):
                continue
            found.append(tgt)
    return found


def _build_vivid_argb8888_payload(
    prim: ModernTextMenuPrimitives,
    base_va: int,
    theme: UIThemePalette,
    data_va: Optional[int] = None,
    split_parts: bool = False,
) -> Any:
    direct = prim.fb_direct_text
    assert prim.wdt_restart_addr is not None
    assert prim.delay_ms_addr is not None
    assert prim.g_boot_mode_addr is not None
    assert prim.pgd_ptr_var is not None
    if direct:
        assert prim.font_table_addr is not None
        assert prim.keymask_addr is not None
        assert prim.keymask_up_bit is not None
        assert prim.keymask_down_bit is not None
        assert prim.keymask_power_bit is not None
    else:
        assert prim.video_printf_addr is not None
        assert prim.video_set_cursor_addr is not None
        assert prim.key_detect_addr is not None
        assert prim.key_struct_addr is not None
        assert prim.key_up_offset is not None
        assert prim.key_down_offset is not None
        assert prim.fgx_var is not None
        assert prim.bgx_var is not None
        assert prim.eorx_var is not None

    pal = SUNSET_ARCADE
    scale = prim.text_font_scale if prim.text_font_scale in (1, 2, 3, 4) else 2
    cw = 8 * scale
    gh = 16 * scale
    pwr_off = prim.key_power_offset if prim.key_power_offset is not None else prim.key_up_offset
    key_down_val = prim.keymask_down_bit if direct else prim.key_down_offset
    key_up_val = prim.keymask_up_bit if direct else prim.key_up_offset
    pwr_val = prim.keymask_power_bit if direct else pwr_off

    credit_text = b"DEVELOPED BY MELEK SAIDANI"
    title_text = b"B  O  O  T    M  E  N  U"
    sub_text = b"CHOOSE YOUR BOOT PATH"
    selected_text = b"SELECTED"
    chev_text = b">>"
    manual_text = b" MANUAL SELECT "
    timer_texts = tuple(f"AUTO BOOT IN {sec}s".encode() for sec in range(1, MENU_AUTO_BOOT_SECONDS + 1))
    labels = (b"RECOVERY", b"FASTBOOT", b"NORMAL BOOT")
    if cw >= 28:
        descs = (b"BOOT TO RECOVERY", b"USB FLASH SERVICE", b"ANDROID SYSTEM")
    elif cw >= 24:
        descs = (b"BOOT TO RECOVERY", b"USB FLASH SERVICE", b"START ANDROID SYSTEM")
    else:
        descs = (b"BOOT TO RECOVERY", b"USB FLASH AND SERVICE MODE", b"START ANDROID SYSTEM")
    cfm_texts = (b"Starting Recovery...", b"Starting Fastboot...", b"Starting System...")
    star_specs = (
        (0.09, 0.11, 6, 0),
        (0.91, 0.10, 5, 1),
        (0.17, 0.21, 4, 2),
        (0.82, 0.20, 5, 3),
        (0.06, 0.33, 4, 1),
        (0.94, 0.35, 6, 0),
        (0.13, 0.46, 5, 3),
        (0.87, 0.44, 4, 2),
        (0.22, 0.09, 3, 3),
        (0.78, 0.07, 3, 1),
        (0.08, 0.58, 4, 2),
        (0.92, 0.56, 5, 0),
    )
    sun_half_frac = (124, 200, 237, 254, 254, 237, 200, 124)
    star_table = bytearray()
    for fx, fy, sz, ci in star_specs:
        star_table += bytes((int(round(fx * 256)) & 0xFF, int(round(fy * 256)) & 0xFF, sz & 0xFF, ci & 0xFF))

    credit_halfw = len(credit_text) * cw // 2
    title_halfw = len(title_text) * cw // 2
    sub_halfw = len(sub_text) * cw // 2

    topbar_h = max(8, gh // 2)
    credit_y = gh
    title_y = credit_y + gh + 12
    shadow_off = max(2, gh // 8)
    shadow_off_x = shadow_off if prim.cursor_is_pixel_xy else cw
    shadow_off_y = shadow_off if prim.cursor_is_pixel_xy else gh
    title_stripe_gap = gh if prim.cursor_is_pixel_xy else gh * 2
    stripe_y = title_y + title_stripe_gap + 8
    stripe_h = max(4, gh // 5)
    sub_y = stripe_y + stripe_h + 14
    pill_y = sub_y + gh + 16
    pill_outer_h = gh + 24
    timer_len = max(len(s) for s in timer_texts)
    pill_outer_w = (max(timer_len, len(manual_text)) + 4) * cw
    pill_border = max(3, gh // 8)
    pill_inner_y = pill_y + pill_border
    pill_inner_h = pill_outer_h - 2 * pill_border
    pill_inner_w = pill_outer_w - 2 * pill_border
    pill_outer_halfw = pill_outer_w // 2
    pill_inner_halfw = pill_inner_w // 2
    timer_halfw = timer_len * cw // 2
    timer_shift = 4
    stripe_seg_w = 6 * cw

    margin_q = 3
    num_w_q = 12
    card_h = gh * 11 // 2
    gap = gh * 5 // 4
    step = card_h + gap
    half_total = (3 * card_h + 2 * gap) // 2
    base_center_off = gh * 5 - half_total
    border = max(3, gh // 6)
    inner_h = card_h - 2 * border
    row_gap = gh * 3 // 4
    label_dy = border + (inner_h - (gh * 2 + row_gap)) // 2
    desc_dy = label_dy + gh + row_gap
    num_dy = border + (inner_h - gh) // 2
    chev_dy = border + (inner_h - gh) // 2 + gh // 3
    pill_dy = border + 7
    pill_h = gh + 12
    pill_inset = max(12, gh * 5 // 8)
    pill_pad_x = max(8, gh * 3 // 8)
    pill_w = 8 * cw + 2 * pill_pad_x
    pill_text_dy = pill_dy + (pill_h - gh) // 2
    text_pad = max(cw, gh * 3 // 4)
    chev_pad = max(16, gh * 3 // 4)
    band_h = inner_h // 3

    b = Thumb2Builder(base_va)
    skip_counter = [0]

    def far_bcc(cond: int, label: str) -> None:
        skip_counter[0] += 1
        skip = f"__skip_{skip_counter[0]}"
        b.bcc_label(cond ^ 1, skip)
        b.b_w_label(label)
        b.label(skip)

    def key_check(value: int, pressed_label: str) -> None:
        skip_counter[0] += 1
        skip = f"__kc_{skip_counter[0]}"
        if direct:
            b.bl_abs(prim.keymask_addr)
            b.movs_imm(2, value)
            b.and_w_reg(0, 0, 2)
            b.cmp_imm(0, 0)
            far_bcc(1, pressed_label)
            return
        b.ldrh_imm(0, 4, value)
        b.cmp_imm(0, 0)
        b.bcc_label(0, skip)
        b.bl_abs(prim.key_detect_addr)
        b.cmp_imm(0, 0)
        far_bcc(1, pressed_label)
        b.label(skip)

    if prim.wrapper_call_addr is not None:
        b.push16(0x10, lr=True)
        b.bl_label("payload_main")
        b.bl_abs(prim.wrapper_call_addr)
        b.pop16(0x10, pc=True)
        b.label("payload_main")

    b.push_w(0x4FF8)

    b.mov32(2, prim.g_boot_mode_addr)
    b.ldr_imm(3, 2, 0)
    b.cmp_imm(3, 0)
    far_bcc(0, "go_menu")
    b.movs_imm(0, 0)
    b.add_sp_imm(4)
    b.pop_w(0x8FF0)

    b.label("go_menu")
    if prim.wdt_mode_reg is not None:
        b.mov32(2, prim.wdt_mode_reg)
        b.ldr_imm(3, 2, 0)
        b.str_sp_imm(3, 0)
    if prim.wdt_disable_addr is not None:
        b.bl_abs(prim.wdt_disable_addr)
    b.bl_abs(prim.wdt_restart_addr)

    if not direct:
        b.mov32(4, prim.key_struct_addr)
    b.mov32(3, prim.pgd_ptr_var)
    b.ldr_imm(8, 3, 0)
    b.ldr_imm(10, 8, 0x38)
    b.ldr_imm(9, 8, 0x3C)
    b.mov_reg(11, 10)
    b.lsrs_imm(11, 11, 6)
    b.movs_imm(5, 2)
    b.movs_imm(6, MENU_AUTO_BOOT_SECONDS)
    b.movs_imm(7, 0)

    b.bl_label("draw_bg")
    b.bl_label("draw_stars")
    b.bl_label("draw_sun")
    b.bl_label("draw_topbar")
    b.bl_label("draw_header")
    b.bl_label("draw_timer")
    b.bl_label("draw_cards")
    if direct and prim.mt_disp_update_addr is not None:
        b.bl_abs(prim.mt_disp_update_addr)

    if prim.backlight_on_addr is not None:
        b.movs_imm(0, 0xFF)
        b.bl_abs(prim.backlight_on_addr)
    if prim.display_set_backlight_addr is not None:
        lvl = prim.display_backlight_level
        if lvl <= 0xFF:
            b.movs_imm(0, lvl)
        else:
            b.movw(0, lvl & 0xFFFF)
        b.bl_abs(prim.display_set_backlight_addr)

    if not direct:
        b.movs_imm(0, 0)
        b.bl_abs(prim.key_detect_addr)

    b.label("wait_init_rel")
    b.bl_abs(prim.wdt_restart_addr)
    key_check(key_down_val, "wait_init_delay")
    key_check(pwr_val, "wait_init_delay")
    key_check(key_up_val, "wait_init_delay")
    b.b_w_label("poll_loop")
    b.label("wait_init_delay")
    b.movs_imm(0, 20)
    b.bl_abs(prim.delay_ms_addr)
    b.b_w_label("wait_init_rel")

    b.label("poll_loop")
    b.bl_abs(prim.wdt_restart_addr)
    key_check(key_down_val, "nav_rel")
    key_check(pwr_val, "ok_rel")
    key_check(key_up_val, "up_rel")
    b.cmp_imm(6, 0)
    far_bcc(0, "poll_delay")
    b.movs_imm(0, 50)
    b.bl_abs(prim.delay_ms_addr)
    b.adds_imm(7, 1)
    b.cmp_imm(7, 20)
    far_bcc(11, "poll_loop")
    b.movs_imm(7, 0)
    b.subs_imm(6, 1)
    far_bcc(0, "auto_boot")
    b.bl_label("draw_timer")
    if direct and prim.mt_disp_update_addr is not None:
        b.bl_abs(prim.mt_disp_update_addr)
    b.b_w_label("poll_loop")

    b.label("poll_delay")
    b.movs_imm(0, 50)
    b.bl_abs(prim.delay_ms_addr)
    b.b_w_label("poll_loop")

    b.label("nav_rel")
    b.bl_abs(prim.wdt_restart_addr)
    b.movs_imm(0, 20)
    b.bl_abs(prim.delay_ms_addr)
    if direct:
        b.bl_abs(prim.keymask_addr)
        b.movs_imm(2, prim.keymask_down_bit)
        b.and_w_reg(0, 0, 2)
    else:
        b.ldrh_imm(0, 4, prim.key_down_offset)
        b.bl_abs(prim.key_detect_addr)
    b.cmp_imm(0, 0)
    far_bcc(1, "nav_rel")
    b.movs_imm(6, 0)
    b.movs_imm(7, 0)
    b.bl_label("draw_timer")
    b.adds_imm(5, 1)
    b.cmp_imm(5, 3)
    b.bcc_label(11, "nav_ok")
    b.movs_imm(5, 0)
    b.label("nav_ok")
    b.bl_label("draw_cards")
    if direct and prim.mt_disp_update_addr is not None:
        b.bl_abs(prim.mt_disp_update_addr)
    b.b_w_label("poll_loop")

    b.label("up_rel")
    b.bl_abs(prim.wdt_restart_addr)
    b.movs_imm(0, 20)
    b.bl_abs(prim.delay_ms_addr)
    if direct:
        b.bl_abs(prim.keymask_addr)
        b.movs_imm(2, prim.keymask_up_bit)
        b.and_w_reg(0, 0, 2)
    else:
        b.ldrh_imm(0, 4, prim.key_up_offset)
        b.bl_abs(prim.key_detect_addr)
    b.cmp_imm(0, 0)
    far_bcc(1, "up_rel")
    b.movs_imm(6, 0)
    b.movs_imm(7, 0)
    b.bl_label("draw_timer")
    b.cmp_imm(5, 0)
    b.bcc_label(1, "up_dec")
    b.movs_imm(5, 2)
    b.b_w_label("up_apply")
    b.label("up_dec")
    b.subs_imm(5, 1)
    b.label("up_apply")
    b.bl_label("draw_cards")
    if direct and prim.mt_disp_update_addr is not None:
        b.bl_abs(prim.mt_disp_update_addr)
    b.b_w_label("poll_loop")

    b.label("ok_rel")
    b.bl_abs(prim.wdt_restart_addr)
    b.movs_imm(0, 20)
    b.bl_abs(prim.delay_ms_addr)
    if direct:
        b.bl_abs(prim.keymask_addr)
        b.movs_imm(2, prim.keymask_power_bit)
        b.and_w_reg(0, 0, 2)
    else:
        b.ldrh_imm(0, 4, pwr_off)
        b.bl_abs(prim.key_detect_addr)
    b.cmp_imm(0, 0)
    far_bcc(1, "ok_rel")
    b.b_w_label("confirm_go")

    b.label("auto_boot")
    b.movs_imm(5, 2)

    b.label("confirm_go")
    b.bl_abs(prim.wdt_restart_addr)
    b.mov32(0, 0)
    b.mov_reg(1, 9)
    b.mov32(2, 0)
    b.mov_reg(3, 10)
    b.mov32(12, pal.confirm_bg)
    b.bl_label("fill_box")
    b.bl_label("draw_topbar")
    b.lsls_imm(2, 5, 4)
    b.lsls_imm(3, 5, 3)
    b.adds_reg(2, 2, 3)
    b.mov32_label(3, "tbl_cfm")
    b.adds_reg(2, 3, 2)
    b.lsls_imm(3, 5, 2)
    b.mov32_label(0, "tbl_cfm_colors")
    b.adds_reg(3, 0, 3)
    b.ldr_imm(3, 3, 0)
    b.lsls_imm(0, 5, 2)
    b.mov32_label(1, "tbl_cfm_halfw")
    b.adds_reg(0, 1, 0)
    b.ldr_imm(0, 0, 0)
    b.mov_reg(1, 10)
    b.lsrs_imm(1, 1, 1)
    b.subs_reg(1, 1, 0)
    b.mov_reg(0, 1)
    b.mov_reg(1, 9)
    b.lsrs_imm(1, 1, 1)
    if gh // 2:
        b.subs_imm(1, gh // 2)
    b.mov32(12, pal.confirm_bg)
    b.bl_label("draw_text")
    b.mov_reg(0, 9)
    b.lsrs_imm(0, 0, 1)
    b.adds_imm(0, gh // 2 + 24)
    b.bl_label("draw_stripe")
    if direct and prim.mt_disp_update_addr is not None:
        b.bl_abs(prim.mt_disp_update_addr)
    b.mov32_label(1, "tbl_modes")
    b.ldrb_reg(2, 1, 5)
    b.mov32(3, prim.g_boot_mode_addr)
    b.str_imm(2, 3, 0)
    b.bl_abs(prim.wdt_restart_addr)
    if not direct:
        b.mov32(0, 0xFFFFFFFF)
        b.mov32(1, 0xFF000000)
        b.bl_label("set_color")
    if prim.wdt_mode_reg is not None:
        b.ldr_sp_imm(3, 0)
        b.mov32(2, 0x00FFFFFF)
        b.and_w_reg(3, 3, 2)
        b.mov32(2, 0x22000000)
        b.orr_w_reg(3, 3, 2)
        b.mov32(2, prim.wdt_mode_reg)
        b.str_imm(3, 2, 0)
    b.mov32(3, prim.g_boot_mode_addr)
    b.ldr_imm(3, 3, 0)
    b.movs_imm(0, 0)
    b.add_sp_imm(4)
    b.pop_w(0x8FF0)

    b.label("draw_bg")
    b.push16(0x70, lr=True)
    b.mov_reg(4, 9)
    b.lsrs_imm(4, 4, 3)
    b.cmp_imm(4, 0)
    far_bcc(0, "bg_done")
    b.movs_imm(5, 0)
    b.movs_imm(6, 0)
    b.label("bg_loop")
    b.mov32_label(0, "tbl_bg")
    b.ldr_reg(0, 0, 5)
    b.mov_reg(12, 0)
    b.mov_reg(0, 6)
    b.mov_reg(1, 4)
    b.movs_imm(2, 0)
    b.mov_reg(3, 10)
    b.bl_label("fill_box")
    b.adds_reg(6, 6, 4)
    b.adds_imm(5, 4)
    b.cmp_imm(5, 32)
    b.bcc_label(11, "bg_loop")
    b.cmp_reg(6, 9)
    b.bcc_label(2, "bg_done")
    b.mov32_label(0, "tbl_bg")
    b.ldr_imm(0, 0, 28)
    b.mov_reg(12, 0)
    b.mov_reg(1, 9)
    b.subs_reg(1, 1, 6)
    b.mov_reg(0, 6)
    b.movs_imm(2, 0)
    b.mov_reg(3, 10)
    b.bl_label("fill_box")
    b.label("bg_done")
    b.pop16(0x70, pc=True)

    b.label("draw_stars")
    b.push16(0xF0, lr=True)
    b.sub_sp_imm(12)
    b.mov_reg(0, 10)
    b.str_sp_imm(0, 4)
    b.mov_reg(0, 9)
    b.str_sp_imm(0, 0)
    b.mov32_label(5, "tbl_stars")
    b.movs_imm(4, len(star_specs))
    b.label("star_loop")
    b.ldrb_imm(0, 5, 1)
    b.ldr_sp_imm(2, 0)
    b.muls(0, 2)
    b.lsrs_imm(0, 0, 8)
    b.ldrb_imm(1, 5, 2)
    b.ldrb_imm(2, 5, 0)
    b.ldr_sp_imm(7, 4)
    b.muls(2, 7)
    b.lsrs_imm(2, 2, 8)
    b.mov_reg(3, 1)
    b.ldrb_imm(6, 5, 3)
    b.lsls_imm(6, 6, 2)
    b.mov32_label(7, "tbl_star_colors")
    b.ldr_reg(6, 7, 6)
    b.mov_reg(12, 6)
    b.bl_label("fill_box")
    b.adds_imm(5, 4)
    b.subs_imm(4, 1)
    b.bcc_label(1, "star_loop")
    b.add_sp_imm(12)
    b.pop16(0xF0, pc=True)

    b.label("draw_sun")
    b.push16(0xF0, lr=True)
    b.sub_sp_imm(36)
    b.mov_reg(0, 10)
    b.lsrs_imm(0, 0, 1)
    b.str_sp_imm(0, 0)
    b.mov_reg(0, 9)
    b.mov32(1, 85)
    b.muls(0, 1)
    b.lsrs_imm(0, 0, 8)
    b.str_sp_imm(0, 4)
    b.mov_reg(0, 10)
    b.mov32(1, 77)
    b.muls(0, 1)
    b.lsrs_imm(0, 0, 8)
    b.ldr_sp_imm(1, 4)
    b.cmp_reg(0, 1)
    b.bcc_label(9, "sun_r_ok")
    b.mov_reg(0, 1)
    b.label("sun_r_ok")
    b.cmp_imm(0, 0)
    far_bcc(0, "sun_done")
    b.str_sp_imm(0, 8)
    b.lsrs_imm(0, 0, 2)
    b.cmp_imm(0, 0)
    far_bcc(0, "sun_done")
    b.str_sp_imm(0, 12)
    b.ldr_sp_imm(0, 4)
    b.ldr_sp_imm(1, 8)
    b.subs_reg(0, 0, 1)
    b.str_sp_imm(0, 24)
    b.movs_imm(4, 0)
    b.label("sun_loop")
    b.mov32_label(7, "tbl_sun_halfw")
    b.ldrb_reg(0, 7, 4)
    b.ldr_sp_imm(1, 8)
    b.muls(0, 1)
    b.lsrs_imm(0, 0, 8)
    b.mov_reg(6, 0)
    b.ldr_sp_imm(2, 0)
    b.subs_reg(2, 2, 6)
    b.lsls_imm(3, 6, 1)
    b.ldr_sp_imm(0, 24)
    b.ldr_sp_imm(1, 12)
    b.lsls_imm(6, 4, 2)
    b.mov32_label(7, "tbl_sun_colors")
    b.ldr_reg(6, 7, 6)
    b.mov_reg(12, 6)
    b.bl_label("fill_box")
    b.ldr_sp_imm(0, 24)
    b.ldr_sp_imm(1, 12)
    b.adds_reg(0, 0, 1)
    b.str_sp_imm(0, 24)
    b.adds_imm(4, 1)
    b.cmp_imm(4, 8)
    b.bcc_label(11, "sun_loop")
    b.label("sun_done")
    b.add_sp_imm(36)
    b.pop16(0xF0, pc=True)

    b.label("draw_topbar")
    b.push16(0x10, lr=True)
    for k in range(4):
        b.mov32_label(0, "tbl_topbar")
        b.ldr_imm(0, 0, k * 4)
        b.mov_reg(12, 0)
        if k == 0:
            b.movs_imm(2, 0)
            b.mov_reg(3, 10)
            b.lsrs_imm(3, 3, 2)
        elif k == 1:
            b.mov_reg(3, 10)
            b.lsrs_imm(3, 3, 2)
            b.mov_reg(2, 3)
        elif k == 2:
            b.mov_reg(3, 10)
            b.lsrs_imm(3, 3, 2)
            b.lsls_imm(2, 3, 1)
        else:
            b.mov_reg(3, 10)
            b.lsrs_imm(3, 3, 2)
            b.lsls_imm(2, 3, 1)
            b.adds_reg(2, 2, 3)
            b.mov_reg(0, 10)
            b.subs_reg(3, 0, 2)
        b.movs_imm(0, 0)
        b.mov32(1, topbar_h)
        b.bl_label("fill_box")
    b.pop16(0x10, pc=True)

    b.label("draw_stripe")
    b.push16(0x10, lr=True)
    b.mov_reg(4, 0)
    for k in range(3):
        b.mov32_label(0, "tbl_stripe")
        b.ldr_imm(0, 0, k * 4)
        b.mov_reg(12, 0)
        b.mov_reg(0, 4)
        b.mov32(1, stripe_h)
        b.mov_reg(2, 10)
        b.lsrs_imm(2, 2, 1)
        off = (-9 + 6 * k) * cw
        b.mov32(3, abs(off))
        if off < 0:
            b.subs_reg(2, 2, 3)
        else:
            b.adds_reg(2, 2, 3)
        b.mov32(3, stripe_seg_w)
        b.bl_label("fill_box")
    b.pop16(0x10, pc=True)

    b.label("draw_header")
    b.push16(0x10, lr=True)
    b.mov32(12, pal.bg_top)
    b.mov_reg(0, 10)
    b.lsrs_imm(0, 0, 1)
    b.mov32(1, credit_halfw)
    b.subs_reg(0, 0, 1)
    b.mov32(1, credit_y)
    b.mov32_label(2, "str_credit")
    b.mov32(3, pal.credit_fg)
    b.bl_label("draw_text")
    b.mov32(12, pal.bg_top)
    b.mov_reg(0, 10)
    b.lsrs_imm(0, 0, 1)
    b.mov32(1, title_halfw)
    b.subs_reg(0, 0, 1)
    b.adds_imm(0, shadow_off_x)
    b.mov32(1, title_y + shadow_off_y)
    b.mov32_label(2, "str_title")
    b.mov32(3, pal.title_shadow)
    b.bl_label("draw_text")
    b.mov32(12, pal.bg_top)
    b.mov_reg(0, 10)
    b.lsrs_imm(0, 0, 1)
    b.mov32(1, title_halfw)
    b.subs_reg(0, 0, 1)
    b.mov32(1, title_y)
    b.mov32_label(2, "str_title")
    b.mov32(3, pal.title_fg)
    b.bl_label("draw_text")
    b.mov32(0, stripe_y)
    b.bl_label("draw_stripe")
    b.mov32(12, pal.bg_top)
    b.mov_reg(0, 10)
    b.lsrs_imm(0, 0, 1)
    b.mov32(1, sub_halfw)
    b.subs_reg(0, 0, 1)
    b.mov32(1, sub_y)
    b.mov32_label(2, "str_sub")
    b.mov32(3, pal.sub_fg)
    b.bl_label("draw_text")
    b.pop16(0x10, pc=True)

    b.label("draw_timer")
    b.push16(0x10, lr=True)
    b.mov32(12, pal.timer_border)
    b.mov32(0, pill_y)
    b.mov32(1, pill_outer_h)
    b.mov_reg(2, 10)
    b.lsrs_imm(2, 2, 1)
    b.mov32(3, pill_outer_halfw)
    b.subs_reg(2, 2, 3)
    b.mov32(3, pill_outer_w)
    b.bl_label("fill_box")
    b.mov32(12, pal.timer_bg)
    b.mov32(0, pill_inner_y)
    b.mov32(1, pill_inner_h)
    b.mov_reg(2, 10)
    b.lsrs_imm(2, 2, 1)
    b.mov32(3, pill_inner_halfw)
    b.subs_reg(2, 2, 3)
    b.mov32(3, pill_inner_w)
    b.bl_label("fill_box")
    b.mov_reg(0, 10)
    b.lsrs_imm(0, 0, 1)
    b.mov32(3, timer_halfw)
    b.subs_reg(0, 0, 3)
    b.mov32(1, pill_y + (pill_outer_h - gh) // 2)
    b.cmp_imm(6, 0)
    b.bcc_label(1, "dt_timer_str")
    b.mov32_label(2, "str_manual")
    b.b_w_label("dt_str_ready")
    b.label("dt_timer_str")
    b.mov_reg(2, 6)
    b.subs_imm(2, 1)
    b.lsls_imm(2, 2, timer_shift)
    b.mov32_label(3, "tbl_timer")
    b.adds_reg(2, 3, 2)
    b.label("dt_str_ready")
    b.mov32(3, pal.timer_fg)
    b.mov32(12, pal.timer_bg)
    b.bl_label("draw_text")
    b.pop16(0x10, pc=True)

    b.label("draw_cards")
    b.push16(0xF0, lr=True)
    b.sub_sp_imm(36)
    b.mov_reg(7, 11)
    b.adds_reg(0, 7, 7)
    b.adds_reg(7, 7, 0)
    b.mov_reg(0, 10)
    b.subs_reg(0, 0, 7)
    b.subs_reg(0, 0, 7)
    b.str_sp_imm(0, 28)
    b.mov_reg(0, 11)
    b.lsls_imm(0, 0, 3)
    b.mov_reg(1, 11)
    b.lsls_imm(1, 1, 2)
    b.adds_reg(0, 0, 1)
    b.str_sp_imm(0, 32)
    b.adds_imm(0, border + text_pad)
    b.adds_reg(0, 0, 7)
    b.str_sp_imm(0, 24)
    b.movs_imm(4, 0)

    b.label("dc_loop")
    b.bl_abs(prim.wdt_restart_addr)
    b.mov_reg(0, 9)
    b.lsrs_imm(0, 0, 1)
    if base_center_off < 0:
        b.mov32(1, -base_center_off)
        b.subs_reg(0, 0, 1)
    elif base_center_off > 0:
        b.mov32(1, base_center_off)
        b.adds_reg(0, 0, 1)
    if step:
        b.mov32(1, step)
        b.mov_reg(2, 4)
        b.muls(2, 1)
        b.adds_reg(0, 0, 2)
    b.mov_reg(6, 0)
    b.cmp_reg(4, 5)
    far_bcc(1, "dc_unsel")

    b.mov32(12, pal.card_sel_border)
    b.mov_reg(0, 6)
    b.mov32(1, card_h)
    b.mov_reg(2, 7)
    b.ldr_sp_imm(3, 28)
    b.bl_label("fill_box")
    b.mov32(12, pal.card_sel_bg)
    b.mov_reg(0, 6)
    b.adds_imm(0, border)
    b.mov32(1, inner_h)
    b.mov_reg(2, 7)
    b.adds_imm(2, border)
    b.ldr_sp_imm(3, 28)
    b.subs_imm(3, border * 2)
    b.bl_label("fill_box")
    b.mov32(12, pal.card_sel_num_bg)
    b.mov_reg(0, 6)
    b.adds_imm(0, border)
    b.mov32(1, inner_h)
    b.mov_reg(2, 7)
    b.adds_imm(2, border)
    b.ldr_sp_imm(3, 32)
    b.bl_label("fill_box")
    b.movs_imm(0, 1)
    b.str_sp_imm(0, 0)
    b.mov32(0, pal.card_sel_bg)
    b.str_sp_imm(0, 4)
    b.mov32(0, pal.card_sel_fg)
    b.str_sp_imm(0, 8)
    b.mov32(0, pal.card_sel_fg)
    b.str_sp_imm(0, 12)
    b.mov32(0, pal.card_sel_num_bg)
    b.str_sp_imm(0, 16)
    b.mov32(0, pal.card_sel_num_fg)
    b.str_sp_imm(0, 20)
    b.b_w_label("dc_texts")

    b.label("dc_unsel")
    b.mov32(12, pal.card_border_unsel)
    b.mov_reg(0, 6)
    b.mov32(1, card_h)
    b.mov_reg(2, 7)
    b.ldr_sp_imm(3, 28)
    b.bl_label("fill_box")
    b.mov32(12, pal.card_bg_unsel)
    b.mov_reg(0, 6)
    b.adds_imm(0, border)
    b.mov32(1, inner_h)
    b.mov_reg(2, 7)
    b.adds_imm(2, border)
    b.ldr_sp_imm(3, 28)
    b.subs_imm(3, border * 2)
    b.bl_label("fill_box")
    for band_idx in range(3):
        b.lsls_imm(0, 4, 3)
        b.lsls_imm(1, 4, 2)
        b.adds_reg(0, 0, 1)
        b.mov32_label(1, "tbl_num_bg")
        b.adds_reg(0, 1, 0)
        b.ldr_imm(12, 0, band_idx * 4)
        b.mov_reg(0, 6)
        b.adds_imm(0, border)
        if band_idx == 1:
            b.adds_imm(0, band_h)
        elif band_idx == 2:
            b.adds_imm(0, 2 * band_h)
        b.mov32(1, band_h if band_idx < 2 else inner_h - 2 * band_h)
        b.mov_reg(2, 7)
        b.adds_imm(2, border)
        b.ldr_sp_imm(3, 32)
        b.bl_label("fill_box")
    b.movs_imm(0, 0)
    b.str_sp_imm(0, 0)
    b.mov32(0, pal.card_bg_unsel)
    b.str_sp_imm(0, 4)
    b.mov32(0, pal.card_label_unsel)
    b.str_sp_imm(0, 8)
    b.lsls_imm(0, 4, 2)
    b.mov32_label(1, "tbl_card_accent")
    b.ldr_reg(0, 1, 0)
    b.str_sp_imm(0, 12)
    b.lsls_imm(0, 4, 3)
    b.lsls_imm(1, 4, 2)
    b.adds_reg(0, 0, 1)
    b.mov32_label(1, "tbl_num_bg")
    b.adds_reg(0, 1, 0)
    b.ldr_imm(0, 0, 4)
    b.str_sp_imm(0, 16)
    b.mov32(0, pal.num_fg_unsel)
    b.str_sp_imm(0, 20)

    b.label("dc_texts")
    b.ldr_sp_imm(0, 16)
    b.mov_reg(12, 0)
    b.ldr_sp_imm(0, 32)
    b.subs_imm(0, 2 * cw)
    b.lsrs_imm(0, 0, 1)
    b.adds_reg(0, 0, 7)
    b.adds_imm(0, border)
    b.mov_reg(1, 6)
    b.adds_imm(1, num_dy)
    b.lsls_imm(2, 4, 2)
    b.mov32_label(3, "tbl_nums")
    b.adds_reg(2, 3, 2)
    b.ldr_sp_imm(3, 20)
    b.bl_label("draw_text")
    b.ldr_sp_imm(0, 4)
    b.mov_reg(12, 0)
    b.ldr_sp_imm(0, 24)
    b.mov_reg(1, 6)
    b.adds_imm(1, label_dy)
    b.lsls_imm(2, 4, 4)
    b.mov32_label(3, "tbl_labels")
    b.adds_reg(2, 3, 2)
    b.ldr_sp_imm(3, 8)
    b.bl_label("draw_text")
    b.ldr_sp_imm(0, 4)
    b.mov_reg(12, 0)
    b.ldr_sp_imm(0, 24)
    b.mov_reg(1, 6)
    b.adds_imm(1, desc_dy)
    b.lsls_imm(2, 4, 5)
    b.lsls_imm(3, 4, 2)
    b.subs_reg(2, 2, 3)
    b.mov32_label(3, "tbl_descs")
    b.adds_reg(2, 3, 2)
    b.ldr_sp_imm(3, 12)
    b.bl_label("draw_text")
    b.ldr_sp_imm(0, 4)
    b.mov_reg(12, 0)
    b.ldr_sp_imm(0, 28)
    b.adds_reg(0, 0, 7)
    b.subs_imm(0, chev_pad + 2 * cw)
    b.mov_reg(1, 6)
    b.adds_imm(1, chev_dy)
    b.mov32_label(2, "str_chev")
    b.ldr_sp_imm(3, 12)
    b.bl_label("draw_text")
    b.ldr_sp_imm(0, 0)
    b.cmp_imm(0, 0)
    far_bcc(0, "dc_next")
    b.mov32(12, pal.pill_border)
    b.mov_reg(0, 6)
    b.adds_imm(0, pill_dy)
    b.mov32(1, pill_h)
    b.ldr_sp_imm(2, 28)
    b.adds_reg(2, 2, 7)
    b.mov32(3, pill_inset + pill_w)
    b.subs_reg(2, 2, 3)
    b.mov32(3, pill_w)
    b.bl_label("fill_box")
    b.mov32(12, pal.pill_bg)
    b.mov_reg(0, 6)
    b.adds_imm(0, pill_dy + 2)
    b.mov32(1, pill_h - 4)
    b.ldr_sp_imm(2, 28)
    b.adds_reg(2, 2, 7)
    b.mov32(3, pill_inset + pill_w - 2)
    b.subs_reg(2, 2, 3)
    b.mov32(3, pill_w - 4)
    b.bl_label("fill_box")
    b.ldr_sp_imm(0, 28)
    b.adds_reg(0, 0, 7)
    b.mov32(3, pill_inset + pill_w - pill_pad_x)
    b.subs_reg(0, 0, 3)
    b.mov_reg(1, 6)
    b.adds_imm(1, pill_text_dy)
    b.mov32_label(2, "str_selected")
    b.mov32(3, pal.pill_fg)
    b.mov32(12, pal.pill_bg)
    b.bl_label("draw_text")
    b.label("dc_next")
    b.adds_imm(4, 1)
    b.cmp_imm(4, 3)
    far_bcc(11, "dc_loop")
    b.add_sp_imm(36)
    b.pop16(0xF0, pc=True)

    b.label("draw_text")
    if direct:
        b.push16(0xF0, lr=True)
        b.sub_sp_imm(32)
        b.mov_reg(4, 0)
        b.mov_reg(5, 1)
        b.mov_reg(6, 2)
        b.mov_reg(7, 3)
        b.mov_reg(0, 12)
        b.str_sp_imm(0, 8)
        b.label("dt_char_loop")
        b.ldrb_imm(0, 6, 0)
        b.adds_imm(6, 1)
        b.cmp_imm(0, 0)
        far_bcc(0, "dt_done")
        b.str_sp_imm(0, 16)
        b.ldr_sp_imm(0, 8)
        b.mov_reg(12, 0)
        b.mov_reg(0, 5)
        b.mov32(1, gh)
        b.mov_reg(2, 4)
        b.mov32(3, cw)
        b.bl_label("fill_box")
        b.ldr_sp_imm(0, 16)
        b.lsls_imm(0, 0, 4)
        b.mov32(1, prim.font_table_addr)
        b.adds_reg(1, 1, 0)
        b.str_sp_imm(1, 0)
        b.mov32(1, 16)
        b.str_sp_imm(1, 12)
        b.str_sp_imm(5, 4)
        b.label("dt_row_loop")
        b.ldr_sp_imm(0, 0)
        b.ldrb_imm(1, 0, 0)
        b.adds_imm(0, 1)
        b.str_sp_imm(0, 0)
        b.cmp_imm(1, 0)
        far_bcc(0, "dt_row_next")
        b.lsls_imm(1, 1, 24)
        b.str_sp_imm(1, 16)
        b.movs_imm(0, 0)
        b.str_sp_imm(0, 20)
        b.label("dt_bit_loop")
        b.ldr_sp_imm(0, 16)
        b.lsls_imm(0, 0, 1)
        b.str_sp_imm(0, 16)
        b.bcc_label(3, "dt_bit_zero")
        b.ldr_sp_imm(0, 20)
        if scale == 2:
            b.lsls_imm(0, 0, 1)
        elif scale != 1:
            b.mov32(1, scale)
            b.muls(0, 1)
        b.adds_reg(0, 0, 4)
        b.mov_reg(2, 0)
        b.mov_reg(0, 5)
        b.mov32(1, scale)
        b.mov32(3, scale)
        b.mov_reg(12, 7)
        b.bl_label("fill_box")
        b.label("dt_bit_zero")
        b.ldr_sp_imm(0, 20)
        b.adds_imm(0, 1)
        b.str_sp_imm(0, 20)
        b.cmp_imm(0, 8)
        b.bcc_label(1, "dt_bit_loop")
        b.label("dt_row_next")
        b.adds_imm(5, scale)
        b.ldr_sp_imm(0, 12)
        b.subs_imm(0, 1)
        b.str_sp_imm(0, 12)
        b.bcc_label(1, "dt_row_loop")
        b.ldr_sp_imm(5, 4)
        b.adds_imm(4, cw)
        b.b_w_label("dt_char_loop")
        b.label("dt_done")
        b.add_sp_imm(32)
        b.pop16(0xF0, pc=True)
    else:
        b.push16(0x70, lr=True)
        b.mov_reg(4, 0)
        b.mov_reg(5, 1)
        b.mov_reg(6, 2)
        b.mov_reg(0, 3)
        b.mov_reg(1, 12)
        b.bl_label("set_color")
        if prim.cursor_is_pixel_xy:
            b.mov_reg(0, 4)
            b.mov_reg(1, 5)
        else:
            b.mov_reg(0, 4)
            if scale == 3:
                b.adds_imm(0, cw // 2)
                b.mov32(2, 43691)
                b.muls(0, 2)
                b.lsrs_imm(0, 0, 20)
            else:
                col_shift = 3 if scale == 1 else 4 if scale == 2 else 5
                b.adds_imm(0, cw // 2)
                b.lsrs_imm(0, 0, col_shift)
            b.mov_reg(1, 5)
            if scale == 3:
                b.adds_imm(1, gh // 2)
                b.mov32(2, 43691)
                b.muls(1, 2)
                b.lsrs_imm(1, 1, 21)
            else:
                row_shift = 4 if scale == 1 else 5 if scale == 2 else 6
                b.adds_imm(1, gh // 2)
                b.lsrs_imm(1, 1, row_shift)
            if prim.cursor_is_row_col:
                b.mov_reg(2, 0)
                b.mov_reg(0, 1)
                b.mov_reg(1, 2)
        b.bl_abs(prim.video_set_cursor_addr)
        b.mov_reg(0, 6)
        b.bl_abs(prim.video_printf_addr)
        b.pop16(0x70, pc=True)

        b.label("set_color")
        b.mov_reg(2, 0)
        b.eors(2, 1)
        c_min = min(prim.fgx_var, prim.bgx_var, prim.eorx_var)
        c_max = max(prim.fgx_var, prim.bgx_var, prim.eorx_var)
        if (
            (c_max - c_min) <= 124
            and ((prim.fgx_var - c_min) & 3) == 0
            and ((prim.bgx_var - c_min) & 3) == 0
            and ((prim.eorx_var - c_min) & 3) == 0
        ):
            b.mov32(3, c_min)
            b.str_imm(0, 3, prim.fgx_var - c_min)
            b.str_imm(1, 3, prim.bgx_var - c_min)
            b.str_imm(2, 3, prim.eorx_var - c_min)
        else:
            b.mov32(3, prim.fgx_var)
            b.str_imm(0, 3, 0)
            b.mov32(3, prim.bgx_var)
            b.str_imm(1, 3, 0)
            b.mov32(3, prim.eorx_var)
            b.str_imm(2, 3, 0)
        b.emit16(0x4770)

    b.label("fill_box")
    b.push16(0x70, lr=False)
    b.cmp_imm(1, 0)
    b.bcc_label(13, "fb_done")
    b.cmp_imm(3, 0)
    b.bcc_label(13, "fb_done")
    b.ldr_imm(4, 8, 0x0C)
    b.ldr_imm(5, 8, 0x38)
    b.mla(0, 0, 5, 2)
    b.lsls_imm(0, 0, 2)
    b.adds_reg(4, 4, 0)
    b.lsls_imm(5, 5, 2)
    b.label("fb_row")
    b.mov_reg(6, 4)
    b.mov_reg(0, 3)
    b.label("fb_col")
    b.str_post4(12, 6)
    b.subs_imm(0, 1)
    b.bcc_label(1, "fb_col")
    b.adds_reg(4, 4, 5)
    b.subs_imm(1, 1)
    b.bcc_label(1, "fb_row")
    b.label("fb_done")
    b.pop16(0x70, pc=False)
    b.emit16(0x4770)

    b.align4()
    data_offset = len(b.buf)
    actual_data_va = data_va if data_va is not None else base_va + data_offset
    b.relocate_tail("tbl_bg", actual_data_va)
    b.label("tbl_bg")
    for v in pal.bg_bands:
        b.emit_word(v)
    b.label("tbl_sun_colors")
    for v in pal.sun_colors:
        b.emit_word(v)
    b.label("tbl_star_colors")
    for v in pal.star_colors:
        b.emit_word(v)
    b.label("tbl_topbar")
    for v in pal.topbar:
        b.emit_word(v)
    b.label("tbl_stripe")
    for v in pal.stripe_colors:
        b.emit_word(v)
    b.label("tbl_card_accent")
    for v in pal.card_accent:
        b.emit_word(v)
    b.label("tbl_num_bg")
    for tri in pal.num_bg_unsel:
        for v in tri:
            b.emit_word(v)
    b.label("tbl_cfm_colors")
    for v in pal.confirm_fg:
        b.emit_word(v)
    b.label("tbl_cfm_halfw")
    for s in cfm_texts:
        b.emit_word(len(s) * cw // 2)
    b.label("tbl_modes")
    b.emit_bytes_raw(bytes([prim.recovery_value & 0xFF, prim.fastboot_value & 0xFF, prim.normal_value & 0xFF, 0]))
    b.align4()
    b.label("tbl_sun_halfw")
    b.emit_bytes_raw(bytes(sun_half_frac))
    b.label("tbl_stars")
    b.emit_bytes_raw(bytes(star_table))
    b.align4()
    b.label("tbl_nums")
    for i in range(3):
        s = f"{i + 1:02d}".encode()
        b.emit_bytes_raw(s + b"\x00" * (4 - len(s)))
    b.align4()
    b.label("tbl_labels")
    for s in labels:
        assert len(s) < 16
        b.emit_bytes_raw(s + b"\x00" * (16 - len(s)))
    b.label("tbl_descs")
    for s in descs:
        assert len(s) < 28
        b.emit_bytes_raw(s + b"\x00" * (28 - len(s)))
    b.label("tbl_timer")
    for s in timer_texts:
        assert len(s) + 1 <= 16
        b.emit_bytes_raw(s + b"\x00" * (16 - len(s)))
    b.label("str_manual")
    b.emit_bytes_raw(manual_text + b"\x00")
    b.align4()
    b.label("str_credit")
    b.emit_bytes_raw(credit_text + b"\x00")
    b.label("str_title")
    b.emit_bytes_raw(title_text + b"\x00")
    b.label("str_sub")
    b.emit_bytes_raw(sub_text + b"\x00")
    b.label("str_chev")
    b.emit_bytes_raw(chev_text + b"\x00")
    b.label("str_selected")
    b.emit_bytes_raw(selected_text + b"\x00")
    b.align4()
    b.label("tbl_cfm")
    for s in cfm_texts:
        assert len(s) < 24
        b.emit_bytes_raw(s + b"\x00" * (24 - len(s)))
    blob = b.finalize()
    if split_parts:
        return blob[:data_offset], blob[data_offset:]
    return blob

def build_modern_text_menu_payload(
    prim: ModernTextMenuPrimitives,
    base_va: int,
    patch_mode: str = "minimal",
    theme_name: str = DEFAULT_THEME,
) -> bytes:
    if not prim.supported:
        raise ValueError("Modern text menu primitives are not ready.")
    if prim.fb_direct_text:
        required_fields = (
            prim.wdt_restart_addr,
            prim.delay_ms_addr,
            prim.keymask_addr,
            prim.keymask_up_bit,
            prim.keymask_down_bit,
            prim.keymask_power_bit,
            prim.g_boot_mode_addr,
            prim.font_table_addr,
            prim.pgd_ptr_var,
        )
    else:
        required_fields = (
            prim.video_printf_addr,
            prim.video_clear_addr,
            prim.video_set_cursor_addr,
            prim.wdt_restart_addr,
            prim.delay_ms_addr,
            prim.key_detect_addr,
            prim.key_struct_addr,
            prim.key_up_offset,
            prim.key_down_offset,
            prim.g_boot_mode_addr,
        )
    for required in required_fields:
        if required is None:
            raise ValueError("Missing modern text menu primitive address.")

    vivid = str(patch_mode).lower() == "vivid-ui"
    chosen_theme = str(theme_name).lower()
    if chosen_theme not in VIVID_THEMES:
        chosen_theme = DEFAULT_THEME

    if prim.fb_direct_text and prim.vivid_ui_ready:
        return _build_vivid_argb8888_payload(prim, base_va, VIVID_THEMES[chosen_theme])

    if vivid and prim.vivid_ui_ready:
        return _build_vivid_argb8888_payload(prim, base_va, VIVID_THEMES[chosen_theme])

    b = Thumb2Builder(base_va)
    b.push_w(0x4FF8)
    b.ldr_lit(2, prim.g_boot_mode_addr)
    b.ldr_imm(3, 2, 0)
    b.cmp_imm(3, 0)
    b.bcc_label(0, "menu_start")
    b.movs_imm(0, 0)
    b.add_sp_imm(4)
    b.pop_w(0x8FF0)

    b.label("menu_start")
    if prim.wdt_mode_reg is not None:
        b.ldr_lit(2, prim.wdt_mode_reg)
        b.ldr_imm(3, 2, 0)
        b.str_sp_imm(3, 0)
    if prim.wdt_disable_addr is not None:
        b.bl_abs(prim.wdt_disable_addr)
    b.bl_abs(prim.wdt_restart_addr)
    b.ldr_lit(4, prim.key_struct_addr)
    b.movs_imm(5, 0)
    b.movs_imm(6, 2)
    if prim.pgd_ptr_var is not None:
        b.ldr_lit(3, prim.pgd_ptr_var)
        b.ldr_imm(3, 3, 0)
        b.ldr_imm(3, 3, 0x3C)
        b.lsrs_imm(6, 3, 5)
        b.subs_imm(6, 4)

    b.label("draw")
    b.bl_abs(prim.wdt_restart_addr)
    b.bl_abs(prim.video_clear_addr)
    if prim.cursor_is_pixel_xy:
        b.movs_imm(0, 0)
        b.lsls_imm(1, 6, 4)
    else:
        b.movs_imm(0, 0)
        b.movs_imm(1, 0)
    b.bl_abs(prim.video_set_cursor_addr)
    b.ldr_label(0, "str_hdr")
    b.bl_abs(prim.video_printf_addr)
    b.cmp_imm(5, 0)
    b.bcc_label(0, "draw_rec")
    b.cmp_imm(5, 1)
    b.bcc_label(0, "draw_fb")
    b.ldr_label(0, "str_rec_un")
    b.bl_abs(prim.video_printf_addr)
    b.ldr_label(0, "str_fb_un")
    b.bl_abs(prim.video_printf_addr)
    b.ldr_label(0, "str_norm_sel")
    b.bl_abs(prim.video_printf_addr)
    b.b_label("wait_rel_or_poll")

    b.label("draw_rec")
    b.ldr_label(0, "str_rec_sel")
    b.bl_abs(prim.video_printf_addr)
    b.ldr_label(0, "str_fb_un")
    b.bl_abs(prim.video_printf_addr)
    b.ldr_label(0, "str_norm_un")
    b.bl_abs(prim.video_printf_addr)
    b.b_label("wait_rel_or_poll")

    b.label("draw_fb")
    b.ldr_label(0, "str_rec_un")
    b.bl_abs(prim.video_printf_addr)
    b.ldr_label(0, "str_fb_sel")
    b.bl_abs(prim.video_printf_addr)
    b.ldr_label(0, "str_norm_un")
    b.bl_abs(prim.video_printf_addr)

    b.label("wait_rel_or_poll")
    if prim.backlight_on_addr is not None:
        b.movs_imm(0, 0xFF)
        b.bl_abs(prim.backlight_on_addr)
    if prim.display_set_backlight_addr is not None:
        b.movw(0, 0x0FFF)
        b.bl_abs(prim.display_set_backlight_addr)
    pwr_off = prim.key_power_offset if prim.key_power_offset is not None else prim.key_up_offset
    b.label("wait_init_rel")
    b.bl_abs(prim.wdt_restart_addr)
    b.ldrh_imm(0, 4, prim.key_down_offset)
    b.bl_abs(prim.key_detect_addr)
    b.cmp_imm(0, 0)
    b.bcc_label(1, "init_wait")
    b.ldrh_imm(0, 4, pwr_off)
    b.bl_abs(prim.key_detect_addr)
    b.cmp_imm(0, 0)
    b.bcc_label(0, "poll")
    b.label("init_wait")
    b.movs_imm(0, 20)
    b.bl_abs(prim.delay_ms_addr)
    b.b_label("wait_init_rel")

    b.label("poll")
    b.bl_abs(prim.wdt_restart_addr)
    b.ldrh_imm(0, 4, prim.key_down_offset)
    b.bl_abs(prim.key_detect_addr)
    b.cmp_imm(0, 0)
    b.bcc_label(1, "nav_rel")
    b.ldrh_imm(0, 4, pwr_off)
    b.bl_abs(prim.key_detect_addr)
    b.cmp_imm(0, 0)
    b.bcc_label(1, "ok_rel")
    b.movs_imm(0, 20)
    b.bl_abs(prim.delay_ms_addr)
    b.b_label("poll")

    b.label("nav_rel")
    b.bl_abs(prim.wdt_restart_addr)
    b.movs_imm(0, 20)
    b.bl_abs(prim.delay_ms_addr)
    b.ldrh_imm(0, 4, prim.key_down_offset)
    b.bl_abs(prim.key_detect_addr)
    b.cmp_imm(0, 0)
    b.bcc_label(1, "nav_rel")
    b.adds_imm(5, 1)
    b.cmp_imm(5, 3)
    b.bcc_label(1, "draw")
    b.movs_imm(5, 0)
    b.b_label("draw")

    b.label("ok_rel")
    b.bl_abs(prim.wdt_restart_addr)
    b.movs_imm(0, 20)
    b.bl_abs(prim.delay_ms_addr)
    b.ldrh_imm(0, 4, pwr_off)
    b.bl_abs(prim.key_detect_addr)
    b.cmp_imm(0, 0)
    b.bcc_label(1, "ok_rel")

    b.bl_abs(prim.wdt_restart_addr)
    b.bl_abs(prim.video_clear_addr)
    if prim.cursor_is_pixel_xy:
        b.movs_imm(0, 0)
        b.lsls_imm(1, 6, 4)
    else:
        b.movs_imm(0, 0)
        b.movs_imm(1, 0)
    b.bl_abs(prim.video_set_cursor_addr)
    b.cmp_imm(5, 0)
    b.bcc_label(0, "set_rec")
    b.cmp_imm(5, 1)
    b.bcc_label(0, "set_fb")
    b.ldr_label(0, "str_start_norm")
    b.movs_imm(5, prim.normal_value)
    b.b_label("write_mode")
    b.label("set_rec")
    b.ldr_label(0, "str_start_rec")
    b.movs_imm(5, prim.recovery_value)
    b.b_label("write_mode")
    b.label("set_fb")
    b.ldr_label(0, "str_start_fb")
    b.movs_imm(5, prim.fastboot_value)

    b.label("write_mode")
    b.bl_abs(prim.video_printf_addr)
    b.ldr_lit(2, prim.g_boot_mode_addr)
    b.str_imm(5, 2, 0)
    b.bl_abs(prim.wdt_restart_addr)
    if prim.wdt_mode_reg is not None:
        b.ldr_sp_imm(3, 0)
        b.ldr_lit(2, 0x00FFFFFF)
        b.emit32(0xEA03, 0x0302)
        b.ldr_lit(2, 0x22000000)
        b.emit32(0xEA43, 0x0302)
        b.ldr_lit(2, prim.wdt_mode_reg)
        b.str_imm(3, 2, 0)
    b.ldr_lit(3, prim.g_boot_mode_addr)
    b.ldr_imm(3, 3, 0)
    b.movs_imm(0, 0)
    b.add_sp_imm(4)
    b.pop_w(0x8FF0)

    b.align4()
    strings = [
        ("str_hdr", b"Boot Menu\n[VOL-: Next | PWR: OK]\n\n"),
        ("str_rec_sel", b"> Recovery\n"),
        ("str_rec_un", b"  Recovery\n"),
        ("str_fb_sel", b"> Fastboot\n"),
        ("str_fb_un", b"  Fastboot\n"),
        ("str_norm_sel", b"> System\n"),
        ("str_norm_un", b"  System\n"),
        ("str_start_rec", b"\nRecovery...\n"),
        ("str_start_fb", b"\nFastboot...\n"),
        ("str_start_norm", b"\nSystem...\n"),
    ]
    for label, data in strings:
        b.label(label)
        b.emit_bytes_raw(data + b"\x00")

    return b.finalize()


def build_modern_vivid_split_payload(
    prim: ModernTextMenuPrimitives,
    code_va: int,
    data_va: int,
    theme_name: str = DEFAULT_THEME,
) -> Tuple[bytes, bytes]:
    if not prim.supported or not prim.vivid_ui_ready:
        raise ValueError("Modern vivid UI primitives are not ready.")
    chosen_theme = str(theme_name).lower()
    if chosen_theme not in VIVID_THEMES:
        chosen_theme = DEFAULT_THEME
    parts = _build_vivid_argb8888_payload(
        prim,
        code_va,
        VIVID_THEMES[chosen_theme],
        data_va=data_va,
        split_parts=True,
    )
    return parts[0], parts[1]
