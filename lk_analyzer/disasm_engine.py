from __future__ import annotations

import re
import struct
from collections import deque
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Set, Tuple

from .arch import DisassemblerBackend
from .models import (
    AppDescriptorInfo,
    ArchDetectionResult,
    Architecture,
    BaseAddressResult,
    BinaryRegion,
    BranchInfo,
    ConfidenceLevel,
    ContainerInfo,
    Evidence,
    FunctionInfo,
    InstructionSet,
    RegionKind,
    XRef,
    XRefType,
)
from .regions import AddressSpace
from .strings import StringIndex

_IDENT_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{1,31}$")
_LDR_PC_RE = re.compile(r"^([a-z0-9]+),\s*\[pc(?:,\s*#(-?0x[0-9a-fA-F]+|-?\d+))?\]$")
_LDR_REG_DEREF_RE = re.compile(r"^([a-z0-9]+),\s*\[([a-z0-9]+)\]$")
_ADD_REG_PC_RE = re.compile(r"^([a-z0-9]+),\s*(?:[a-z0-9]+,\s*)?pc$|^([a-z0-9]+),\s*pc,\s*([a-z0-9]+)$")
_ADR_RE = re.compile(r"^([a-z0-9]+),\s*#(-?0x[0-9a-fA-F]+|-?\d+)$")
_ADRP_RE = re.compile(r"^([xw][0-9]+),\s*#(0x[0-9a-fA-F]+|\d+)$")
_ADD_IMM_RE = re.compile(r"^([xw][0-9]+),\s*([xw][0-9]+),\s*#(0x[0-9a-fA-F]+|\d+)$")
_LDR_REG_IMM_RE = re.compile(r"^([xw][0-9]+),\s*\[([xw][0-9]+)(?:,\s*#(0x[0-9a-fA-F]+|\d+))?\]$")
_MOVW_MOVT_RE = re.compile(r"^([a-z0-9]+),\s*#(0x[0-9a-fA-F]+|\d+)$")
_IMM_TARGET_RE = re.compile(r"#(0x[0-9a-fA-F]+|\d+)$")

_ARM_COND_BRANCHES = {
    "beq", "bne", "bcs", "bhs", "bcc", "blo", "bmi", "bpl", "bvs", "bvc",
    "bhi", "bls", "bge", "blt", "bgt", "ble",
    "beq.w", "bne.w", "bcs.w", "bhs.w", "bcc.w", "blo.w", "bmi.w", "bpl.w",
    "bvs.w", "bvc.w", "bhi.w", "bls.w", "bge.w", "blt.w", "bgt.w", "ble.w",
    "cbz", "cbnz",
}

_ARM64_COND_BRANCHES = {
    "b.eq", "b.ne", "b.cs", "b.hs", "b.cc", "b.lo", "b.mi", "b.pl", "b.vs", "b.vc",
    "b.hi", "b.ls", "b.ge", "b.lt", "b.gt", "b.le", "b.al",
    "cbz", "cbnz", "tbz", "tbnz",
}

_VECTOR_NAMES = [
    "_start",
    "arm_undefined",
    "arm_syscall",
    "arm_prefetch_abort",
    "arm_data_abort",
    "arm_reserved",
    "arm_irq",
    "arm_fiq",
]


@dataclass
class DisasmEngineResult:
    functions: Dict[int, FunctionInfo]
    xrefs: List[XRef]
    app_descriptors: List[AppDescriptorInfo]


def _default_isa_for_arch(arch_info: ArchDetectionResult) -> InstructionSet:
    if arch_info.architecture == Architecture.ARM64:
        return InstructionSet.AARCH64
    if arch_info.instruction_set == InstructionSet.THUMB:
        return InstructionSet.THUMB
    return InstructionSet.ARM


def _code_vaddr_bounds(regions: List[BinaryRegion], addr_space: AddressSpace) -> List[Tuple[int, int]]:
    code_kinds = {
        RegionKind.VECTOR_TABLE,
        RegionKind.CODE_ARM,
        RegionKind.CODE_THUMB,
        RegionKind.CODE_AARCH64,
        RegionKind.CODE_MIXED,
    }
    bounds = [(r.vaddr, r.vaddr + r.size) for r in regions if r.kind in code_kinds and r.size > 0]
    if not bounds:
        return [(addr_space.base_address, addr_space.end_address)]
    return bounds


def _in_bounds(va: int, bounds: List[Tuple[int, int]]) -> bool:
    for lo, hi in bounds:
        if lo <= va < hi:
            return True
    return False


def _discover_app_descriptors(
    addr_space: AddressSpace,
    arch_info: ArchDetectionResult,
    disasm: DisassemblerBackend,
    string_index: StringIndex,
    code_bounds: List[Tuple[int, int]],
) -> List[AppDescriptorInfo]:

    if not addr_space.base_is_known:
        return []

    is_64 = arch_info.architecture == Architecture.ARM64
    ptr_sz = 8 if is_64 else 4
    struct_sz = ptr_sz * 4
    fmt = "<4Q" if is_64 else "<4I"
    payload = addr_space.payload
    results: List[AppDescriptorInfo] = []
    seen_tables: Set[int] = set()


    for off in range(0, len(payload) - struct_sz + 1, ptr_sz):
        name_ptr, init_raw, entry_raw, flags = struct.unpack_from(fmt, payload, off)
        if flags > 0xFFFF:
            continue
        if init_raw == 0 and entry_raw == 0:
            continue


        str_entry = string_index.by_vaddr.get(name_ptr)
        if str_entry is None or not _IDENT_RE.match(str_entry.value):
            continue

        if len(str_entry.value) < 3 or str_entry.value.lower() in ("null", "true", "false", "none", "error"):
            continue

        def _validate_fn(raw_ptr: int) -> Tuple[bool, Optional[int], bool]:
            if raw_ptr == 0:
                return True, None, False
            if is_64:
                if (raw_ptr & 3) != 0 or not _in_bounds(raw_ptr, code_bounds):
                    return False, None, False
                raw_code = addr_space.read_bytes(raw_ptr, 24)
                if raw_code is None:
                    return False, None, False
                insns = list(disasm.disasm_lite(raw_code, raw_ptr, InstructionSet.AARCH64, count=6))
                if len(insns) < 2:
                    return False, None, False
                strong = any(
                    (mn in ("stp", "sub") and "sp" in op) or mn in ("b", "bl")
                    for _, _, mn, op in insns
                )
                return strong, raw_ptr, False
            else:
                is_thumb = bool(raw_ptr & 1)
                fn_va = raw_ptr & ~1
                if not _in_bounds(fn_va, code_bounds):
                    return False, None, False
                if not is_thumb and (fn_va & 3) != 0:
                    return False, None, False
                if is_thumb and (fn_va & 1) != 0:
                    return False, None, False
                raw_code = addr_space.read_bytes(fn_va, 24)
                if raw_code is None:
                    return False, None, False
                isa = InstructionSet.THUMB if is_thumb else InstructionSet.ARM

                insns = list(disasm.disasm_lite(raw_code, fn_va, isa, count=6))
                if len(insns) < 2:
                    return False, None, False
                strong = any(
                    (mn in ("push", "push.w", "stmdb", "stmfd") and "lr" in op)
                    or (mn in ("sub", "sub.w") and op.startswith("sp"))
                    or (idx == 0 and mn in ("b", "b.w"))
                    for idx, (_, _, mn, op) in enumerate(insns)
                )
                return strong, fn_va, is_thumb

        ok_init, init_va, init_thumb = _validate_fn(init_raw)
        if not ok_init:
            continue
        ok_entry, entry_va, entry_thumb = _validate_fn(entry_raw)
        if not ok_entry:
            continue

        table_va = addr_space.payload_offset_to_va(off)
        if table_va in seen_tables:
            continue
        seen_tables.add(table_va)


        classic_app = str_entry.value.lower() in (
            "mt_boot", "aboot", "shell", "tests", "fastboot", "charger", "lk2nd", "boot", "pcba"
        )
        conf = ConfidenceLevel.CONFIRMED if (classic_app or (init_va and entry_va)) else ConfidenceLevel.INFERRED
        results.append(
            AppDescriptorInfo(
                table_vaddr=table_va,
                name=str_entry.value,
                name_vaddr=name_ptr,
                init_func=init_va,
                init_is_thumb=init_thumb,
                entry_func=entry_va,
                entry_is_thumb=entry_thumb,
                flags=flags,
                confidence=conf,
            )
        )

    return results


def _is_return_instruction(mnem: str, op_str: str, arch: Architecture) -> bool:
    if arch == Architecture.ARM64:
        return mnem in ("ret", "eret")

    if mnem == "bx" and op_str.strip() == "lr":
        return True
    if mnem in ("pop", "pop.w", "ldm", "ldmia", "ldmfd") and "pc" in op_str:
        return True
    if mnem in ("mov", "movs") and op_str.startswith("pc,"):
        return True
    if mnem in ("ldr", "ldr.w") and op_str.startswith("pc,"):
        return True
    return False


def _parse_branch_target(op_str: str) -> Optional[int]:
    m = _IMM_TARGET_RE.search(op_str)
    if not m:
        return None
    try:
        return int(m.group(1), 0)
    except ValueError:
        return None


def _analyze_single_function(
    func_addr: int,
    isa: InstructionSet,
    addr_space: AddressSpace,
    disasm: DisassemblerBackend,
    string_index: StringIndex,
    code_bounds: List[Tuple[int, int]],
    known_func_entries: Set[int],
    max_func_size: int = 0x8000,
) -> Tuple[int, int, List[BranchInfo], List[XRef], Set[int], List[Tuple[int, InstructionSet, str]], Set[int]]:

    arch = disasm.architecture
    is_thumb = isa == InstructionSet.THUMB
    is_arm64 = arch == Architecture.ARM64 or isa == InstructionSet.AARCH64

    visited_blocks: Set[int] = set()
    decoded_addrs: Set[int] = set()
    literal_addrs: Set[int] = set()
    block_queue: deque[int] = deque([func_addr])

    branches: List[BranchInfo] = []
    xrefs: List[XRef] = []
    discovered_callees: List[Tuple[int, InstructionSet, str]] = []
    seen_xref_keys: Set[Tuple[int, int, XRefType]] = set()

    max_end = func_addr + (2 if is_thumb else 4)
    insn_count = 0
    block_chunk = 0x80

    def _add_xref(src: int, tgt: int, xtype: XRefType, ins_txt: str, preview: str = "") -> None:
        key = (src, tgt, xtype)
        if key in seen_xref_keys:
            return
        seen_xref_keys.add(key)
        xrefs.append(
            XRef(
                source_addr=src,
                source_func=func_addr,
                target_addr=tgt,
                xref_type=xtype,
                instruction=ins_txt,
                target_preview=preview,
            )
        )

    def _classify_resolved_address(src: int, target_va: int, ins_txt: str, allow_func_ptr: bool = True) -> None:

        se = string_index.lookup(target_va)
        if se is not None:
            _add_xref(src, se.vaddr, XRefType.STRING_REF, ins_txt, se.value[:100])
            return


        if allow_func_ptr and not is_arm64:
            if (target_va & 1) == 1:
                fn_va = target_va & ~1
                if _in_bounds(fn_va, code_bounds) and fn_va != func_addr:
                    raw = addr_space.read_bytes(fn_va, 12)
                    if raw and disasm.is_valid_function_prologue(raw, fn_va, InstructionSet.THUMB):
                        _add_xref(src, fn_va, XRefType.FUNC_PTR, ins_txt, f"Thumb fn 0x{fn_va:08x}")
                        discovered_callees.append((fn_va, InstructionSet.THUMB, "func_ptr"))
                        return
            elif (target_va & 3) == 0 and _in_bounds(target_va, code_bounds) and target_va != func_addr:

                raw = addr_space.read_bytes(target_va, 8)
                if raw:
                    ins0 = list(disasm.disasm_lite(raw, target_va, InstructionSet.ARM, count=1))
                    if ins0 and ins0[0][2] in ("push", "stmdb", "stmfd") and "lr" in ins0[0][3]:
                        _add_xref(src, target_va, XRefType.FUNC_PTR, ins_txt, f"ARM fn 0x{target_va:08x}")
                        discovered_callees.append((target_va, InstructionSet.ARM, "func_ptr"))
                        return

        if allow_func_ptr and is_arm64 and (target_va & 3) == 0 and _in_bounds(target_va, code_bounds) and target_va != func_addr:
            raw = addr_space.read_bytes(target_va, 8)
            if raw:
                ins0 = list(disasm.disasm_lite(raw, target_va, InstructionSet.AARCH64, count=1))
                if ins0 and ins0[0][2] == "stp" and "x29" in ins0[0][3] and "x30" in ins0[0][3]:
                    _add_xref(src, target_va, XRefType.FUNC_PTR, ins_txt, f"AArch64 fn 0x{target_va:08x}")
                    discovered_callees.append((target_va, InstructionSet.AARCH64, "func_ptr"))
                    return


        if addr_space.contains_va(target_va):
            _add_xref(src, target_va, XRefType.DATA_REF, ins_txt)

    max_blocks = 256
    while block_queue and len(visited_blocks) < max_blocks:
        blk_start = block_queue.popleft()
        if blk_start in visited_blocks or blk_start in decoded_addrs or blk_start in literal_addrs:
            continue
        if blk_start < func_addr or blk_start >= func_addr + max_func_size:
            continue
        if blk_start != func_addr and blk_start in known_func_entries:
            continue
        if not _in_bounds(blk_start, code_bounds):
            continue

        visited_blocks.add(blk_start)


        reg_lit_val: Dict[str, int] = {}
        reg_resolved_va: Dict[str, int] = {}
        reg_movw: Dict[str, int] = {}
        reg_adrp: Dict[str, int] = {}

        cur_va = blk_start
        stop_block = False

        while not stop_block and cur_va < func_addr + max_func_size:
            if cur_va in literal_addrs:
                break
            if cur_va != blk_start and cur_va in decoded_addrs:
                break
            if cur_va != func_addr and cur_va in known_func_entries:
                break

            avail = min(block_chunk, (func_addr + max_func_size) - cur_va)
            chunk = addr_space.read_bytes(cur_va, avail)
            if not chunk or len(chunk) < (2 if is_thumb else 4):
                break

            insns = list(disasm.disasm_lite(chunk, cur_va, isa))
            if not insns:
                break

            advanced_va = cur_va
            for addr, size, mnem, op in insns:
                if addr in literal_addrs:
                    stop_block = True
                    break
                if addr != blk_start and addr in decoded_addrs:
                    stop_block = True
                    break
                if addr != func_addr and addr in known_func_entries:
                    stop_block = True
                    break

                decoded_addrs.add(addr)
                insn_count += 1
                if addr + size > max_end:
                    max_end = addr + size
                advanced_va = addr + size
                ins_txt = f"{mnem} {op}".strip()


                if not is_arm64:

                    if mnem in ("ldr", "ldr.w") and "[pc" in op:
                        m = _LDR_PC_RE.match(op)
                        if m:
                            dst = m.group(1)
                            imm = int(m.group(2), 0) if m.group(2) else 0
                            lit_va = (((addr + 4) & ~3) + imm) if is_thumb else (addr + 8 + imm)
                            lit_val = addr_space.read_u32(lit_va)
                            if lit_val is not None:
                                literal_addrs.add(lit_va)
                                literal_addrs.add(lit_va + 2)
                                reg_lit_val[dst] = lit_val
                                reg_resolved_va.pop(dst, None)

                                if addr_space.contains_va(lit_val) or addr_space.contains_va(lit_val & ~1):
                                    _classify_resolved_address(addr, lit_val, ins_txt)

                    elif mnem in ("add", "add.w") and "pc" in op:
                        m_pic = _ADD_REG_PC_RE.match(op)
                        if m_pic:
                            if m_pic.group(1):
                                dst = m_pic.group(1)
                                src_r = dst
                            else:
                                dst = m_pic.group(2)
                                src_r = m_pic.group(3)
                            if src_r in reg_lit_val:
                                pc_val = (addr + 4) if is_thumb else (addr + 8)
                                resolved = (reg_lit_val[src_r] + pc_val) & 0xFFFFFFFF
                                reg_resolved_va[dst] = resolved
                                _classify_resolved_address(addr, resolved, ins_txt)

                    elif mnem in ("ldr", "ldr.w") and "[" in op and "," not in op.split("[", 1)[1]:
                        m_deref = _LDR_REG_DEREF_RE.match(op)
                        if m_deref:
                            dst, base_r = m_deref.group(1), m_deref.group(2)
                            if base_r in reg_resolved_va:
                                got_slot = reg_resolved_va[base_r]
                                target_val = addr_space.read_u32(got_slot)
                                if target_val is not None:
                                    reg_resolved_va[dst] = target_val
                                    _classify_resolved_address(addr, target_val, ins_txt)
                            elif dst in reg_lit_val:
                                reg_lit_val.pop(dst, None)

                    elif mnem in ("adr", "adr.w"):
                        m_adr = _ADR_RE.match(op)
                        if m_adr:
                            dst = m_adr.group(1)
                            target_va = int(m_adr.group(2), 0)


                            if not addr_space.contains_va(target_va) and target_va < 0x10000:
                                pc_base = ((addr + 4) & ~3) if is_thumb else (addr + 8)
                                target_va = pc_base + target_va
                            reg_resolved_va[dst] = target_va
                            _classify_resolved_address(addr, target_va, ins_txt)

                    elif mnem in ("movw",):
                        m_mw = _MOVW_MOVT_RE.match(op)
                        if m_mw:
                            reg_movw[m_mw.group(1)] = int(m_mw.group(2), 0) & 0xFFFF
                    elif mnem in ("movt",):
                        m_mt = _MOVW_MOVT_RE.match(op)
                        if m_mt and m_mt.group(1) in reg_movw:
                            dst = m_mt.group(1)
                            full32 = ((int(m_mt.group(2), 0) & 0xFFFF) << 16) | reg_movw[dst]
                            reg_resolved_va[dst] = full32
                            _classify_resolved_address(addr, full32, ins_txt)
                else:

                    if mnem == "adrp":
                        m_ap = _ADRP_RE.match(op)
                        if m_ap:
                            reg_adrp[m_ap.group(1)] = int(m_ap.group(2), 0)
                    elif mnem == "add":
                        m_add = _ADD_IMM_RE.match(op)
                        if m_add and m_add.group(2) in reg_adrp:
                            dst = m_add.group(1)
                            full64 = reg_adrp[m_add.group(2)] + int(m_add.group(3), 0)
                            reg_resolved_va[dst] = full64
                            _classify_resolved_address(addr, full64, ins_txt)
                    elif mnem == "adr":
                        m_adr = _ADR_RE.match(op)
                        if m_adr:
                            dst = m_adr.group(1)
                            target_va = int(m_adr.group(2), 0)
                            reg_resolved_va[dst] = target_va
                            _classify_resolved_address(addr, target_va, ins_txt)
                    elif mnem == "ldr":

                        m_ri = _LDR_REG_IMM_RE.match(op)
                        if m_ri and m_ri.group(2) in reg_adrp:
                            dst = m_ri.group(1)
                            imm = int(m_ri.group(3), 0) if m_ri.group(3) else 0
                            slot_va = reg_adrp[m_ri.group(2)] + imm
                            val = addr_space.read_u64(slot_va) if dst.startswith("x") else addr_space.read_u32(slot_va)
                            if val is not None:
                                reg_resolved_va[dst] = val
                                _classify_resolved_address(addr, val, ins_txt)
                            else:
                                _classify_resolved_address(addr, slot_va, ins_txt, allow_func_ptr=False)
                        else:
                            tgt_lit = _parse_branch_target(op)
                            if tgt_lit is not None and addr_space.contains_va(tgt_lit):
                                literal_addrs.add(tgt_lit)
                                dst = op.split(",")[0].strip()
                                val = addr_space.read_u64(tgt_lit) if dst.startswith("x") else addr_space.read_u32(tgt_lit)
                                if val is not None:
                                    reg_resolved_va[dst] = val
                                    _classify_resolved_address(addr, val, ins_txt)


                if mnem in ("bl", "blx", "blr"):
                    tgt = _parse_branch_target(op)
                    is_indirect = tgt is None
                    switches_isa = (mnem == "blx") and (not is_indirect)
                    if tgt is not None:
                        if is_arm64:
                            target_isa = InstructionSet.AARCH64
                        elif mnem == "blx":
                            target_isa = InstructionSet.ARM if is_thumb else InstructionSet.THUMB
                        else:
                            target_isa = isa

                        branches.append(
                            BranchInfo(
                                source_addr=addr,
                                target_addr=tgt,
                                mnemonic=mnem,
                                op_str=op,
                                is_call=True,
                                is_conditional=False,
                                is_indirect=False,
                                switches_isa=switches_isa,
                            )
                        )
                        if _in_bounds(tgt, code_bounds):
                            _add_xref(addr, tgt, XRefType.CALL, ins_txt)
                            discovered_callees.append((tgt, target_isa, "call_target"))
                    else:
                        branches.append(
                            BranchInfo(
                                source_addr=addr,
                                target_addr=None,
                                mnemonic=mnem,
                                op_str=op,
                                is_call=True,
                                is_conditional=False,
                                is_indirect=True,
                                switches_isa=(mnem == "blx"),
                            )
                        )
                    continue


                if mnem in ("tbb", "tbh"):
                    branches.append(
                        BranchInfo(
                            source_addr=addr,
                            target_addr=None,
                            mnemonic=mnem,
                            op_str=op,
                            is_call=False,
                            is_conditional=True,
                            is_indirect=True,
                        )
                    )

                    if "[pc," in op:
                        tbl_va = addr + size
                        entry_sz = 1 if mnem == "tbb" else 2
                        first_case_va: Optional[int] = None
                        for idx in range(32):
                            e_va = tbl_va + idx * entry_sz
                            if first_case_va is not None and e_va >= first_case_va:
                                break
                            raw_e = addr_space.read_bytes(e_va, entry_sz)
                            if not raw_e:
                                break
                            off_val = raw_e[0] if entry_sz == 1 else struct.unpack("<H", raw_e)[0]
                            case_va = tbl_va + off_val * 2
                            if case_va <= tbl_va or case_va >= func_addr + max_func_size:
                                break
                            if first_case_va is None or case_va < first_case_va:
                                first_case_va = case_va
                            literal_addrs.add(e_va)
                            block_queue.append(case_va)
                    stop_block = True
                    break


                if mnem in ("b", "b.w"):
                    tgt = _parse_branch_target(op)
                    branches.append(
                        BranchInfo(
                            source_addr=addr,
                            target_addr=tgt,
                            mnemonic=mnem,
                            op_str=op,
                            is_call=False,
                            is_conditional=False,
                            is_indirect=(tgt is None),
                        )
                    )
                    if tgt is not None:
                        if tgt == addr:

                            pass
                        elif (
                            func_addr <= tgt < func_addr + 0x2000
                            and tgt not in known_func_entries
                            and _in_bounds(tgt, code_bounds)
                        ):

                            block_queue.append(tgt)
                        elif _in_bounds(tgt, code_bounds):

                            _add_xref(addr, tgt, XRefType.BRANCH, ins_txt)
                            raw = addr_space.read_bytes(tgt, 12)
                            if raw and disasm.is_valid_function_prologue(raw, tgt, isa):
                                discovered_callees.append((tgt, isa, "tail_call"))
                    stop_block = True
                    break


                cond_set = _ARM64_COND_BRANCHES if is_arm64 else _ARM_COND_BRANCHES
                if mnem in cond_set:
                    tgt = _parse_branch_target(op)
                    branches.append(
                        BranchInfo(
                            source_addr=addr,
                            target_addr=tgt,
                            mnemonic=mnem,
                            op_str=op,
                            is_call=False,
                            is_conditional=True,
                            is_indirect=(tgt is None),
                        )
                    )
                    if tgt is not None and func_addr <= tgt < func_addr + max_func_size and _in_bounds(tgt, code_bounds):
                        if tgt not in known_func_entries:
                            block_queue.append(tgt)
                    continue


                if _is_return_instruction(mnem, op, arch) or mnem in ("bx", "br"):
                    if mnem in ("bx", "br") and op.strip() != "lr":
                        branches.append(
                            BranchInfo(
                                source_addr=addr,
                                target_addr=None,
                                mnemonic=mnem,
                                op_str=op,
                                is_call=False,
                                is_conditional=False,
                                is_indirect=True,
                            )
                        )
                    stop_block = True
                    break

            if advanced_va == cur_va:
                break
            cur_va = advanced_va

    return max_end, insn_count, branches, xrefs, literal_addrs, discovered_callees, decoded_addrs


def _prologue_sweep_candidates(
    addr_space: AddressSpace,
    arch_info: ArchDetectionResult,
    code_bounds: List[Tuple[int, int]],
    covered_addrs: Set[int],
    literal_addrs: Set[int],
) -> List[Tuple[int, InstructionSet]]:

    candidates: List[Tuple[int, InstructionSet]] = []
    payload = addr_space.payload
    base = addr_space.base_address

    for lo, hi in code_bounds:
        start_off = max(0, lo - base)
        end_off = min(len(payload), hi - base)
        if arch_info.architecture == Architecture.ARM64:
            off = start_off + ((4 - (start_off % 4)) % 4)
            while off + 4 <= end_off:
                va = base + off
                if va not in covered_addrs and va not in literal_addrs:
                    w = struct.unpack_from("<I", payload, off)[0]


                    if (w & 0xFFC07FFF) == 0xA9807BFD or (w & 0xFFC07FFF) == 0xA9007BFD:
                        candidates.append((va, InstructionSet.AARCH64))
                off += 4
        else:

            if arch_info.instruction_set in (InstructionSet.ARM, InstructionSet.ARM_THUMB_MIXED):
                off = start_off + ((4 - (start_off % 4)) % 4)
                while off + 4 <= end_off:
                    va = base + off
                    if va not in covered_addrs and va not in literal_addrs:
                        w = struct.unpack_from("<I", payload, off)[0]
                        if (w & 0xFFFF4000) == 0xE92D4000 and (w & 0xFFFF0000) == 0xE92D0000:
                            candidates.append((va, InstructionSet.ARM))
                    off += 4


            if arch_info.instruction_set in (InstructionSet.THUMB, InstructionSet.ARM_THUMB_MIXED):
                off = start_off + (start_off % 2)
                while off + 4 <= end_off:
                    va = base + off
                    if va not in covered_addrs and va not in literal_addrs:
                        hw0 = struct.unpack_from("<H", payload, off)[0]
                        if (hw0 & 0xFF00) == 0xB500:
                            candidates.append((va, InstructionSet.THUMB))
                            off += 4
                            continue
                        if hw0 == 0xE92D:
                            hw1 = struct.unpack_from("<H", payload, off + 2)[0]
                            if (hw1 & 0x4000) != 0 and (hw1 & 0x8000) == 0:
                                candidates.append((va, InstructionSet.THUMB))
                                off += 4
                                continue
                    off += 2

    return candidates


def run_disassembly_and_xrefs(
    addr_space: AddressSpace,
    container: ContainerInfo,
    arch_info: ArchDetectionResult,
    base_info: BaseAddressResult,
    regions: List[BinaryRegion],
    string_index: StringIndex,
    disasm: DisassemblerBackend,
    progress_cb: Optional[Callable[[str], None]] = None,
) -> DisasmEngineResult:

    if arch_info.architecture == Architecture.UNKNOWN:
        return DisasmEngineResult(functions={}, xrefs=[], app_descriptors=[])

    code_bounds = _code_vaddr_bounds(regions, addr_space)
    default_isa = _default_isa_for_arch(arch_info)


    seeds: Dict[int, Tuple[InstructionSet, str, ConfidenceLevel, ConfidenceLevel, str, List[Evidence]]] = {}

    def _add_seed(
        va: int,
        isa: InstructionSet,
        name: str,
        name_conf: ConfidenceLevel,
        bound_conf: ConfidenceLevel,
        source: str,
        ev: Optional[Evidence] = None,
    ) -> None:
        if not _in_bounds(va, code_bounds):
            return
        if va in seeds:

            old = seeds[va]
            rank = {ConfidenceLevel.CONFIRMED: 2, ConfidenceLevel.INFERRED: 1, ConfidenceLevel.UNKNOWN: 0}
            new_name = name if rank[name_conf] > rank[old[2]] else old[1]
            new_nconf = name_conf if rank[name_conf] > rank[old[2]] else old[2]
            new_bconf = bound_conf if rank[bound_conf] > rank[old[3]] else old[3]
            ev_list = list(old[5])
            if ev is not None:
                ev_list.append(ev)
            seeds[va] = (old[0], new_name, new_nconf, new_bconf, old[4], ev_list)
            return
        seeds[va] = (isa, name, name_conf, bound_conf, source, [ev] if ev else [])


    for sym in container.elf_symbols:
        if sym.sym_type == "STT_FUNC" and addr_space.contains_va(sym.address):
            sym_isa = (
                InstructionSet.AARCH64
                if arch_info.architecture == Architecture.ARM64
                else (InstructionSet.THUMB if sym.is_thumb else InstructionSet.ARM)
            )
            _add_seed(
                sym.address,
                sym_isa,
                sym.name,
                ConfidenceLevel.CONFIRMED,
                ConfidenceLevel.CONFIRMED,
                "elf_symtab",
                Evidence("elf_symtab", f"ELF STT_FUNC symbol '{sym.name}'", sym.address, 1.0),
            )


    if base_info.entry_point is not None:
        entry_isa = (
            InstructionSet.AARCH64
            if arch_info.architecture == Architecture.ARM64
            else (InstructionSet.THUMB if base_info.entry_is_thumb else InstructionSet.ARM)
        )
        _add_seed(
            base_info.entry_point,
            entry_isa,
            "_start",
            base_info.entry_confidence,
            base_info.entry_confidence,
            "entry_point",
            Evidence("entry_point", f"Image entry point at 0x{base_info.entry_point:08x}", base_info.entry_point, 1.0),
        )

        if arch_info.architecture == Architecture.ARM32 and arch_info.has_vector_table:
            vec_va = base_info.entry_point
            vec_bytes = addr_space.read_bytes(vec_va, 32)
            if vec_bytes:
                for idx in range(8):
                    ins_va = vec_va + idx * 4
                    ins_list = list(disasm.disasm_lite(vec_bytes[idx * 4 : (idx + 1) * 4], ins_va, InstructionSet.ARM, count=1))
                    if ins_list and ins_list[0][2] == "b":
                        tgt = _parse_branch_target(ins_list[0][3])
                        if tgt is not None and _in_bounds(tgt, code_bounds):
                            vname = _VECTOR_NAMES[idx] if idx > 0 else "_reset_handler"
                            _add_seed(
                                tgt,
                                InstructionSet.ARM,
                                vname,
                                ConfidenceLevel.CONFIRMED,
                                ConfidenceLevel.CONFIRMED,
                                "vector_table",
                                Evidence("vector_table", f"ARM32 exception vector #{idx} target", tgt, 1.0),
                            )


    linker = base_info.linker_symbols
    if linker.kmain_addr is not None:
        kmain_isa = (
            InstructionSet.AARCH64
            if arch_info.architecture == Architecture.ARM64
            else (InstructionSet.THUMB if linker.kmain_is_thumb else InstructionSet.ARM)
        )
        _add_seed(
            linker.kmain_addr,
            kmain_isa,
            "kmain",
            linker.confidence,
            linker.confidence,
            "crt0_kmain",
            Evidence("crt0_kmain", "Direct crt0.S boot call target before halt loop", linker.kmain_addr, 1.0),
        )


    if progress_cb:
        progress_cb("Scanning for LK APP_START descriptors...")
    app_descriptors = _discover_app_descriptors(addr_space, arch_info, disasm, string_index, code_bounds)
    for app in app_descriptors:
        if app.init_func is not None:
            fn_isa = (
                InstructionSet.AARCH64
                if arch_info.architecture == Architecture.ARM64
                else (InstructionSet.THUMB if app.init_is_thumb else InstructionSet.ARM)
            )
            _add_seed(
                app.init_func,
                fn_isa,
                f"app_{app.name}_init",
                app.confidence,
                app.confidence,
                "app_descriptor",
                Evidence(
                    "app_descriptor",
                    f"APP_START({app.name}) init pointer from table @ 0x{app.table_vaddr:08x}",
                    app.init_func,
                    1.0,
                ),
            )
        if app.entry_func is not None:
            fn_isa = (
                InstructionSet.AARCH64
                if arch_info.architecture == Architecture.ARM64
                else (InstructionSet.THUMB if app.entry_is_thumb else InstructionSet.ARM)
            )
            _add_seed(
                app.entry_func,
                fn_isa,
                f"app_{app.name}_entry",
                app.confidence,
                app.confidence,
                "app_descriptor",
                Evidence(
                    "app_descriptor",
                    f"APP_START({app.name}) entry pointer from table @ 0x{app.table_vaddr:08x}",
                    app.entry_func,
                    1.0,
                ),
            )


    if progress_cb:
        progress_cb(f"Running mode-aware recursive descent from {len(seeds)} initial seeds...")

    functions: Dict[int, FunctionInfo] = {}
    all_xrefs: List[XRef] = []
    global_covered: Set[int] = set()
    global_literals: Set[int] = set()

    worklist: deque[Tuple[int, InstructionSet, str]] = deque()
    queued: Set[int] = set()

    for va, (isa, _name, _nc, _bc, src, _ev) in seeds.items():
        worklist.append((va, isa, src))
        queued.add(va)

    known_entries: Set[int] = set(seeds.keys())

    def _process_queue(max_funcs: int = 8000) -> None:
        while worklist and len(functions) < max_funcs:
            fva, fisa, fsrc = worklist.popleft()
            if fva in functions or fva in global_literals:
                continue
            if not _in_bounds(fva, code_bounds):
                continue

            known_entries.add(fva)
            end_va, icount, branches, xrefs, lits, callees, decoded = _analyze_single_function(
                fva,
                fisa,
                addr_space,
                disasm,
                string_index,
                code_bounds,
                known_entries,
            )
            if icount == 0:
                continue

            global_covered.update(decoded)
            global_literals.update(lits)
            all_xrefs.extend(xrefs)

            if fva in seeds:
                _, fname, nconf, bconf, ssrc, evs = seeds[fva]
            else:
                fname = f"sub_{fva:08x}"
                nconf = ConfidenceLevel.UNKNOWN
                bconf = ConfidenceLevel.CONFIRMED if fsrc == "call_target" else ConfidenceLevel.INFERRED
                ssrc = fsrc
                evs = [Evidence(fsrc, f"Discovered via {fsrc} ({fisa.value})", fva, 0.85 if fsrc == "call_target" else 0.6)]

            str_refs: List[str] = []
            str_addrs: List[int] = []
            data_refs: List[int] = []
            seen_str: Set[int] = set()
            seen_data: Set[int] = set()
            for xr in xrefs:
                if xr.xref_type == XRefType.STRING_REF and xr.target_addr not in seen_str:
                    seen_str.add(xr.target_addr)
                    str_addrs.append(xr.target_addr)
                    str_refs.append(xr.target_preview)
                elif xr.xref_type == XRefType.DATA_REF and xr.target_addr not in seen_data:
                    seen_data.add(xr.target_addr)
                    data_refs.append(xr.target_addr)

            functions[fva] = FunctionInfo(
                address=fva,
                end_address=end_va,
                size=max(0, end_va - fva),
                isa=fisa,
                name=fname,
                name_confidence=nconf,
                boundary_confidence=bconf,
                discovery_source=ssrc,
                instruction_count=icount,
                string_refs=str_refs,
                string_ref_addrs=str_addrs,
                data_refs=data_refs,
                branches=branches,
                evidence=evs,
            )

            for c_va, c_isa, c_src in callees:
                if c_va not in queued and c_va not in functions and _in_bounds(c_va, code_bounds):
                    queued.add(c_va)
                    worklist.append((c_va, c_isa, c_src))

    _process_queue()


    if progress_cb:
        progress_cb(
            f"Recursive descent found {len(functions)} functions; sweeping uncovered code for callbacks/drivers..."
        )
    sweep_cands = _prologue_sweep_candidates(addr_space, arch_info, code_bounds, global_covered, global_literals)
    for c_va, c_isa in sweep_cands:
        if c_va not in queued and c_va not in functions and c_va not in global_covered and c_va not in global_literals:
            queued.add(c_va)
            worklist.append((c_va, c_isa, "prologue_sweep"))
    _process_queue()


    for xr in all_xrefs:
        if xr.source_func is None or xr.source_func not in functions:
            continue
        src_fn = functions[xr.source_func]
        if xr.xref_type in (XRefType.CALL, XRefType.BRANCH, XRefType.FUNC_PTR):
            if xr.target_addr in functions and xr.target_addr != xr.source_func:
                if xr.target_addr not in src_fn.callees:
                    src_fn.callees.append(xr.target_addr)
                dst_fn = functions[xr.target_addr]
                if xr.source_func not in dst_fn.callers:
                    dst_fn.callers.append(xr.source_func)
        elif xr.xref_type == XRefType.STRING_REF:
            se = string_index.by_vaddr.get(xr.target_addr)
            if se is not None and xr.source_func not in se.xref_functions:
                se.xref_functions.append(xr.source_func)


    if addr_space.base_is_known:
        is_64 = arch_info.architecture == Architecture.ARM64
        ptr_sz = 8 if is_64 else 4
        fmt = "<Q" if is_64 else "<I"
        for reg in regions:
            if reg.kind not in (RegionKind.RODATA, RegionKind.DATA, RegionKind.POINTER_TABLE):
                continue
            poff = addr_space.va_to_payload_offset(reg.vaddr)
            if poff is None:
                continue
            end_p = min(len(addr_space.payload), poff + reg.size)
            for off in range(poff, end_p - ptr_sz + 1, ptr_sz):
                raw_ptr = struct.unpack_from(fmt, addr_space.payload, off)[0]
                tgt = raw_ptr if is_64 else (raw_ptr & ~1)
                if tgt in functions:
                    fn = functions[tgt]

                    if not is_64:
                        ptr_is_thumb = bool(raw_ptr & 1)
                        if ptr_is_thumb != (fn.isa == InstructionSet.THUMB):
                            continue
                    src_va = addr_space.payload_offset_to_va(off)
                    all_xrefs.append(
                        XRef(
                            source_addr=src_va,
                            source_func=None,
                            target_addr=tgt,
                            xref_type=XRefType.TABLE_REF,
                            instruction=f".word 0x{raw_ptr:08x}",
                            target_preview=fn.name,
                        )
                    )

    if progress_cb:
        progress_cb(f"Disassembly complete: {len(functions)} functions, {len(all_xrefs)} XREFs.")

    return DisasmEngineResult(
        functions=functions,
        xrefs=all_xrefs,
        app_descriptors=app_descriptors,
    )
