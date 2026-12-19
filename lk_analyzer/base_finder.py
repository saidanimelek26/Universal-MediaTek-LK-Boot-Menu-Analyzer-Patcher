from __future__ import annotations

import re
import struct
from collections import Counter
from typing import Dict, List, Optional, Tuple

import capstone

from .models import (
    ArchDetectionResult,
    Architecture,
    BaseAddressResult,
    ConfidenceLevel,
    ContainerInfo,
    Evidence,
    ImageFormat,
    LinkerSymbolsInfo,
)

_ASCII_STR_RE = re.compile(rb"[\x20-\x7e]{6,}\x00")


def _parse_arm_ldr_pc_offset(ins: capstone.CsInsn) -> Optional[int]:

    if ins.mnemonic != "ldr":
        return None
    op = ins.op_str
    if "[pc" not in op:
        return None
    m = re.search(r"\[pc(?:,\s*#(-?0x[0-9a-fA-F]+|-?\d+))?\]", op)
    if not m:
        return None
    imm = int(m.group(1), 0) if m.group(1) else 0
    return ins.address + 8 + imm


def _parse_arm64_ldr_lit_target(ins: capstone.CsInsn) -> Optional[int]:

    if ins.mnemonic != "ldr":
        return None
    m = re.search(r"#(0x[0-9a-fA-F]+|\d+)$", ins.op_str)
    if not m:
        return None
    return int(m.group(1), 0)


def _analyze_arm32_crt0(payload: bytes) -> Optional[Tuple[int, LinkerSymbolsInfo, List[Evidence]]]:

    if len(payload) < 0x100:
        return None

    cs = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    entry_insns = list(cs.disasm(payload[:4], 0))
    if not entry_insns:
        return None


    start_off = 0
    if entry_insns[0].mnemonic == "b":
        try:
            target = int(entry_insns[0].op_str.lstrip("#"), 0)
            if 0 < target < min(len(payload), 0x400):
                start_off = target
        except ValueError:
            pass


    scan_end = min(len(payload), start_off + 0x220)
    code_insns = list(cs.disasm(payload[start_off:scan_end], start_off))
    if len(code_insns) < 8:
        return None

    reg_literals: Dict[str, Tuple[int, int]] = {}
    pc_base_regs: Dict[str, int] = {}
    reloc_base: Optional[int] = None
    reloc_end: Optional[int] = None
    reloc_cont_va: Optional[int] = None
    reloc_cont_local_off: Optional[int] = None
    boot_arg_addr: Optional[int] = None
    evidence: List[Evidence] = []

    for idx, ins in enumerate(code_insns):
        mnem = ins.mnemonic
        op = ins.op_str


        if mnem == "mov" and op.endswith(", pc"):
            dst = op.split(",")[0].strip()
            pc_base_regs[dst] = ins.address + 8
        elif mnem == "sub":
            parts = [p.strip() for p in op.split(",")]
            if len(parts) == 3 and parts[1] in pc_base_regs and parts[2].startswith("#"):
                try:
                    imm = int(parts[2][1:], 0)
                    pc_base_regs[parts[0]] = pc_base_regs[parts[1]] - imm
                except ValueError:
                    pass


        lit_off = _parse_arm_ldr_pc_offset(ins)
        if lit_off is not None and 0 <= lit_off <= len(payload) - 4:
            val = struct.unpack_from("<I", payload, lit_off)[0]
            dst = op.split(",")[0].strip()
            reg_literals[dst] = (lit_off, val)


            if idx + 1 < len(code_insns):
                nxt = code_insns[idx + 1]
                if nxt.mnemonic == "str" and f"[{dst}]" in nxt.op_str and boot_arg_addr is None:
                    boot_arg_addr = val


        if mnem == "cmp":
            parts = [p.strip() for p in op.split(",")]
            if len(parts) == 2:
                a, b = parts
                if a in pc_base_regs and pc_base_regs[a] == 0 and b in reg_literals:
                    reloc_base = reg_literals[b][1]
                elif b in pc_base_regs and pc_base_regs[b] == 0 and a in reg_literals:
                    reloc_base = reg_literals[a][1]


        if mnem == "bx":
            reg = op.strip()
            if reg in reg_literals and reloc_base is not None:
                cont_va = reg_literals[reg][1]
                local_off = cont_va - reloc_base
                if ins.address < local_off < ins.address + 0x80 and local_off < len(payload):
                    reloc_cont_va = cont_va
                    reloc_cont_local_off = local_off

                    for _r, (_lo, v) in reg_literals.items():
                        if reloc_base < v <= reloc_base + len(payload) + 0x10000:
                            span = v - reloc_base
                            if abs(span - len(payload)) <= 0x4000:
                                reloc_end = v
                    break

    if reloc_base is None or reloc_cont_va is None or reloc_cont_local_off is None:
        return None


    cont_insns = list(cs.disasm(payload[reloc_cont_local_off : min(len(payload), reloc_cont_local_off + 0x140)], reloc_cont_va))
    if len(cont_insns) < 6:
        return None


    evidence.append(
        Evidence(
            source="crt0_relocation",
            detail=(
                f"Verified ARM32 crt0.S self-relocation stub: __code_start=0x{reloc_base:08x}, "
                f"continuation=0x{reloc_cont_va:08x} (offset 0x{reloc_cont_local_off:x})"
                + (f", __data_end=0x{reloc_end:08x} (span=0x{reloc_end - reloc_base:x} vs payload=0x{len(payload):x})" if reloc_end else "")
            ),
            address=reloc_base,
            weight=1.0,
        )
    )

    linker = LinkerSymbolsInfo(
        code_start=reloc_base,
        data_end=reloc_end,
        boot_arg_addr=boot_arg_addr,
        reloc_continuation_va=reloc_cont_va,
        confidence=ConfidenceLevel.CONFIRMED,
        evidence=list(evidence),
    )


    post_literals: List[Tuple[int, str, int]] = []
    for idx, ins in enumerate(cont_insns):
        mnem = ins.mnemonic
        op = ins.op_str

        lit_va = _parse_arm_ldr_pc_offset(ins)
        if lit_va is not None:
            lit_off = lit_va - reloc_base
            if 0 <= lit_off <= len(payload) - 4:
                val = struct.unpack_from("<I", payload, lit_off)[0]
                dst = op.split(",")[0].strip()
                post_literals.append((ins.address, dst, val))
                if dst == "sp" and linker.stack_top is None:
                    linker.stack_top = val


        if mnem in ("bl", "blx") and idx + 1 < len(cont_insns):
            nxt = cont_insns[idx + 1]
            if nxt.mnemonic == "b" and nxt.op_str == f"#0x{nxt.address:x}":
                try:
                    kmain_target = int(op.lstrip("#"), 0)
                    if reloc_base <= kmain_target < reloc_base + len(payload):
                        linker.kmain_addr = kmain_target
                        linker.kmain_is_thumb = mnem == "blx"
                        evidence.append(
                            Evidence(
                                source="crt0_kmain",
                                detail=(
                                    f"crt0.S calls kmain via `{mnem} 0x{kmain_target:08x}` "
                                    f"before halt loop at 0x{nxt.address:08x}"
                                ),
                                address=kmain_target,
                                weight=1.0,
                            )
                        )
                        linker.evidence.append(evidence[-1])
                except ValueError:
                    pass
                break


    for i in range(len(post_literals) - 2):
        _, d0, v0 = post_literals[i]
        _, d1, v1 = post_literals[i + 1]
        _, d2, v2 = post_literals[i + 2]
        if d0 == "r0" and d1 == "r1" and d2 == "r2":
            if reloc_base <= v0 <= v2 and reloc_base <= v1 <= v2:
                linker.data_start_rom = v0
                linker.data_start = v1
                linker.data_end = v2

                if i + 4 < len(post_literals):
                    _, b0, bv0 = post_literals[i + 3]
                    _, b1, bv1 = post_literals[i + 4]
                    if b0 == "r0" and b1 == "r1" and bv1 >= bv0 >= reloc_base:
                        linker.bss_start = bv0
                        linker.bss_end = bv1
                break


    if linker.bss_start is None and len(post_literals) >= 2:
        for i in range(len(post_literals) - 1, 0, -1):
            _, d0, v0 = post_literals[i - 1]
            _, d1, v1 = post_literals[i]
            if d0 == "r0" and d1 == "r1" and v1 >= v0 >= reloc_base + len(payload) - 0x4000:
                linker.bss_start = v0
                linker.bss_end = v1
                break

    return reloc_base, linker, evidence


def _analyze_arm64_crt0(payload: bytes) -> Optional[Tuple[int, LinkerSymbolsInfo, List[Evidence]]]:

    if len(payload) < 0x100:
        return None
    cs = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    first = list(cs.disasm(payload[:4], 0))
    if not first:
        return None

    start_off = 0
    if first[0].mnemonic == "b":
        try:
            tgt = int(first[0].op_str.lstrip("#"), 0)
            if 0 < tgt < min(len(payload), 0x800):
                start_off = tgt
        except ValueError:
            pass

    insns = list(cs.disasm(payload[start_off : min(len(payload), start_off + 0x260)], start_off))
    if len(insns) < 6:
        return None

    reg_lits: Dict[str, int] = {}
    adr_zero_regs = set()
    base_cand: Optional[int] = None
    data_end_cand: Optional[int] = None
    kmain_off: Optional[int] = None
    evidence: List[Evidence] = []

    for idx, ins in enumerate(insns):
        mnem = ins.mnemonic
        op = ins.op_str
        if mnem == "adr":
            parts = [p.strip() for p in op.split(",")]
            if len(parts) == 2 and parts[1].startswith("#"):
                try:
                    if int(parts[1][1:], 0) == 0:
                        adr_zero_regs.add(parts[0])
                except ValueError:
                    pass
        lit_off = _parse_arm64_ldr_lit_target(ins)
        if lit_off is not None and 0 <= lit_off <= len(payload) - 8:
            dst = op.split(",")[0].strip()
            val = struct.unpack_from("<Q", payload, lit_off)[0] if dst.startswith("x") else struct.unpack_from("<I", payload, lit_off)[0]
            reg_lits[dst] = val

        if mnem == "cmp":
            parts = [p.strip() for p in op.split(",")]
            if len(parts) == 2:
                if parts[0] in adr_zero_regs and parts[1] in reg_lits:
                    base_cand = reg_lits[parts[1]]
                elif parts[1] in adr_zero_regs and parts[0] in reg_lits:
                    base_cand = reg_lits[parts[0]]

        if mnem == "bl" and idx + 1 < len(insns):
            nxt = insns[idx + 1]
            if nxt.mnemonic == "b" and nxt.op_str == f"#0x{nxt.address:x}":
                try:
                    kmain_off = int(op.lstrip("#"), 0)
                except ValueError:
                    pass

    if base_cand is None or base_cand < 0x10000:
        return None

    for val in reg_lits.values():
        if base_cand < val <= base_cand + len(payload) + 0x10000:
            if abs((val - base_cand) - len(payload)) <= 0x8000:
                data_end_cand = val
                break

    evidence.append(
        Evidence(
            source="crt0_arm64_relocation",
            detail=f"AArch64 startup relocation compares runtime _start against 0x{base_cand:x}",
            address=base_cand,
            weight=0.95 if data_end_cand else 0.85,
        )
    )
    kmain_va = (base_cand + kmain_off) if kmain_off is not None else None
    linker = LinkerSymbolsInfo(
        code_start=base_cand,
        data_end=data_end_cand,
        kmain_addr=kmain_va,
        kmain_is_thumb=False,
        confidence=ConfidenceLevel.CONFIRMED if data_end_cand else ConfidenceLevel.INFERRED,
        evidence=list(evidence),
    )
    return base_cand, linker, evidence


def _statistical_base_inference(
    payload: bytes,
    arch: Architecture,
) -> Tuple[Optional[int], ConfidenceLevel, List[Dict[str, object]], List[Evidence]]:

    n = len(payload)
    if n < 256:
        return None, ConfidenceLevel.UNKNOWN, [], []

    str_offsets = {m.start() for m in _ASCII_STR_RE.finditer(payload)}
    if len(str_offsets) < 10:
        return None, ConfidenceLevel.UNKNOWN, [], [
            Evidence(
                source="statistical_base",
                detail=f"Too few ASCII strings ({len(str_offsets)}) for pointer-to-string base inference.",
                weight=0.0,
            )
        ]

    word_size = 8 if arch == Architecture.ARM64 else 4
    fmt = "<Q" if word_size == 8 else "<I"
    aligned_len = n - (n % word_size)


    bucket_1m: Counter[int] = Counter()
    words: List[int] = []
    min_ptr = 0x00100000
    max_ptr = 0xFFFFFFFFFFFF if word_size == 8 else 0xFFFF0000

    for off in range(0, aligned_len, word_size):
        w = struct.unpack_from(fmt, payload, off)[0]
        if min_ptr <= w <= max_ptr and (w & 0xFFFF) != 0xFFFF:
            words.append(w)
            bucket_1m[w & ~0xFFFFF] += 1

    if not words:
        return None, ConfidenceLevel.UNKNOWN, [], []


    top_1m = [b for b, _c in bucket_1m.most_common(6)]
    cand_scores: Counter[int] = Counter()


    candidate_words: List[int] = []
    for w in words:
        b1m = w & ~0xFFFFF
        if b1m in top_1m or (b1m - 0x100000) in top_1m:
            candidate_words.append(w)


    str_by_low16: Dict[int, List[int]] = {}
    for so in str_offsets:
        str_by_low16.setdefault(so & 0xFFFF, []).append(so)

    for w in candidate_words:
        low16 = w & 0xFFFF
        matching_offs = str_by_low16.get(low16)
        if not matching_offs:
            continue
        for so in matching_offs:
            base = w - so
            if base >= 0x10000 and (base & 0xFFFF) == 0:
                cand_scores[base] += 1

    if not cand_scores:
        return None, ConfidenceLevel.UNKNOWN, [], [
            Evidence(
                source="statistical_base",
                detail="No 64KB-aligned candidate base achieved string-pointer alignment hits.",
                weight=0.0,
            )
        ]

    top_cands = cand_scores.most_common(5)
    candidates_list = [
        {"base_address": f"0x{b:08x}", "string_pointer_hits": int(score)}
        for b, score in top_cands
    ]

    best_base, best_hits = top_cands[0]
    runner_up = top_cands[1][1] if len(top_cands) > 1 else 0

    if best_hits >= 20 and best_hits >= max(runner_up * 2, runner_up + 15):
        ev = [
            Evidence(
                source="statistical_base",
                detail=(
                    f"Pointer-to-string-start voting selected 0x{best_base:08x} "
                    f"with {best_hits} exact hits (runner-up: {runner_up})"
                ),
                address=best_base,
                weight=0.85,
            )
        ]
        return best_base, ConfidenceLevel.INFERRED, candidates_list, ev

    ev = [
        Evidence(
            source="statistical_base",
            detail=(
                f"Base address voting inconclusive (best=0x{best_base:08x} with {best_hits} hits, "
                f"runner-up={runner_up}); marked UNKNOWN."
            ),
            address=best_base,
            weight=0.2,
        )
    ]
    return None, ConfidenceLevel.UNKNOWN, candidates_list, ev


def _validate_base_against_strings(payload: bytes, arch: Architecture, base: int) -> int:

    str_offsets = {m.start() for m in _ASCII_STR_RE.finditer(payload)}
    if not str_offsets:
        return 0
    word_size = 8 if arch == Architecture.ARM64 else 4
    fmt = "<Q" if word_size == 8 else "<I"
    aligned_len = len(payload) - (len(payload) % word_size)
    hits = 0
    end_va = base + len(payload)
    for off in range(0, aligned_len, word_size):
        w = struct.unpack_from(fmt, payload, off)[0]
        if base <= w < end_va and (w - base) in str_offsets:
            hits += 1
    return hits


def find_base_and_entry(
    payload: bytes,
    container: ContainerInfo,
    arch_info: ArchDetectionResult,
) -> BaseAddressResult:

    evidence: List[Evidence] = []
    linker = LinkerSymbolsInfo()
    candidate_bases: List[Dict[str, object]] = []


    if container.image_format in (ImageFormat.ELF32, ImageFormat.ELF64):
        load_segs = [s for s in container.elf_segments if s.p_type == "PT_LOAD" and s.filesz > 0]
        base_va = min(s.vaddr for s in load_segs) if load_segs else None
        load_pa = min(s.paddr for s in load_segs) if load_segs else None
        entry = container.elf_entry
        entry_thumb = False
        if arch_info.architecture == Architecture.ARM32 and entry is not None and (entry & 1):
            entry_thumb = True
            entry &= ~1


        for sec in container.elf_sections:
            if sec.name == ".text" and linker.code_start is None:
                linker.code_start = sec.vaddr
            elif sec.name == ".data":
                linker.data_start = sec.vaddr
                linker.data_end = sec.vaddr + sec.size
            elif sec.name == ".bss":
                linker.bss_start = sec.vaddr
                linker.bss_end = sec.vaddr + sec.size
        for sym in container.elf_symbols:
            if sym.name == "kmain":
                linker.kmain_addr = sym.address
                linker.kmain_is_thumb = sym.is_thumb
        linker.confidence = ConfidenceLevel.CONFIRMED

        evidence.append(
            Evidence(
                source="elf_headers",
                detail=(
                    f"ELF PT_LOAD base=0x{(base_va or 0):08x}, paddr=0x{(load_pa or 0):08x}, "
                    f"entry=0x{(entry or 0):08x}"
                ),
                address=base_va,
                weight=1.0,
            )
        )
        return BaseAddressResult(
            base_address=base_va,
            base_confidence=ConfidenceLevel.CONFIRMED if base_va is not None else ConfidenceLevel.UNKNOWN,
            load_address=load_pa,
            load_confidence=ConfidenceLevel.CONFIRMED if load_pa is not None else ConfidenceLevel.UNKNOWN,
            entry_point=entry,
            entry_confidence=ConfidenceLevel.CONFIRMED if entry is not None else ConfidenceLevel.UNKNOWN,
            entry_is_thumb=entry_thumb,
            linker_symbols=linker,
            evidence=evidence,
        )


    mkimg_load_addr: Optional[int] = None
    if container.mkimg_parts:
        part = container.mkimg_parts[container.selected_part_index]
        if part.load_address is not None:
            mkimg_load_addr = part.load_address
            evidence.append(
                Evidence(
                    source="mkimg_header",
                    detail=f"MKIMG part '{part.name}' specifies maddr=0x{mkimg_load_addr:08x}",
                    address=mkimg_load_addr,
                    weight=0.95,
                )
            )


    base_va: Optional[int] = None
    base_conf = ConfidenceLevel.UNKNOWN
    if arch_info.architecture == Architecture.ARM32:
        crt0_res = _analyze_arm32_crt0(payload)
        if crt0_res is not None:
            base_va, linker, crt0_ev = crt0_res
            base_conf = linker.confidence
            evidence.extend(crt0_ev)
            str_hits = _validate_base_against_strings(payload, arch_info.architecture, base_va)
            evidence.append(
                Evidence(
                    source="base_cross_validation",
                    detail=f"Cross-check at 0x{base_va:08x}: {str_hits} binary words point directly to ASCII string starts",
                    address=base_va,
                    weight=1.0 if str_hits >= 20 else 0.5,
                )
            )
            candidate_bases.append({"base_address": f"0x{base_va:08x}", "string_pointer_hits": str_hits})
    elif arch_info.architecture == Architecture.ARM64:
        crt0_res = _analyze_arm64_crt0(payload)
        if crt0_res is not None:
            base_va, linker, crt0_ev = crt0_res
            base_conf = linker.confidence
            evidence.extend(crt0_ev)
            str_hits = _validate_base_against_strings(payload, arch_info.architecture, base_va)
            candidate_bases.append({"base_address": f"0x{base_va:08x}", "string_pointer_hits": str_hits})


    if base_va is None and mkimg_load_addr is not None:
        hits = _validate_base_against_strings(payload, arch_info.architecture, mkimg_load_addr)
        candidate_bases.append({"base_address": f"0x{mkimg_load_addr:08x}", "string_pointer_hits": hits})
        if hits >= 15:
            base_va = mkimg_load_addr
            base_conf = ConfidenceLevel.CONFIRMED
            evidence.append(
                Evidence(
                    source="mkimg_validated_base",
                    detail=f"MKIMG maddr 0x{mkimg_load_addr:08x} validated with {hits} string-pointer hits",
                    address=mkimg_load_addr,
                    weight=1.0,
                )
            )

    if base_va is None:
        stat_base, stat_conf, stat_cands, stat_ev = _statistical_base_inference(
            payload, arch_info.architecture
        )
        candidate_bases.extend(stat_cands)
        evidence.extend(stat_ev)
        if stat_base is not None:
            base_va = stat_base
            base_conf = stat_conf


    if mkimg_load_addr is not None:
        load_addr = mkimg_load_addr
        load_conf = ConfidenceLevel.CONFIRMED
    elif base_va is not None:

        load_addr = base_va
        load_conf = ConfidenceLevel.INFERRED
        evidence.append(
            Evidence(
                source="load_address_note",
                detail=(
                    "MKIMG header has sentinel maddr (0xFFFFFFFF); runtime load address is inferred as "
                    f"linked base 0x{base_va:08x} (note: crt0.S self-relocates if loaded elsewhere by preloader)."
                ),
                address=base_va,
                weight=0.6,
            )
        )
    else:
        load_addr = None
        load_conf = ConfidenceLevel.UNKNOWN

    if base_va is not None and arch_info.has_vector_table:
        entry_point = base_va + (arch_info.vector_table_offset or 0)
        entry_conf = base_conf
    elif base_va is not None:
        entry_point = base_va
        entry_conf = ConfidenceLevel.INFERRED
    else:
        entry_point = None
        entry_conf = ConfidenceLevel.UNKNOWN

    return BaseAddressResult(
        base_address=base_va,
        base_confidence=base_conf,
        load_address=load_addr,
        load_confidence=load_conf,
        entry_point=entry_point,
        entry_confidence=entry_conf,
        entry_is_thumb=False,
        linker_symbols=linker,
        candidate_bases=candidate_bases,
        evidence=evidence,
    )
