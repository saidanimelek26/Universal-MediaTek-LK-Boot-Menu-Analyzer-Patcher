from __future__ import annotations

import re
from collections import Counter
from typing import Dict, List, Optional, Set, Tuple

from .arch import DisassemblerBackend
from .models import (
    AnalysisReport,
    Architecture,
    BootDecisionBranch,
    BootFlowReconstruction,
    BootModeVariableInfo,
    ConfidenceLevel,
    Evidence,
    InitSequenceItem,
    IntegrationPointCandidate,
    ReusableFunctionEntry,
    SubsystemFinding,
    XRef,
    XRefType,
)
from .modern_menu import (
    decode_cfg_function,
    discover_direct_menu_hook,
    discover_modern_boot_mode_variable,
    discover_modern_hook,
    is_modern_oppo_lk,
)
from .regions import AddressSpace

_PROFILE_LABEL_RE = re.compile(r"\[PROFILE\]\s*-*\s*([A-Za-z0-9_./ ]+?)\s+takes\s+%d\s*ms", re.IGNORECASE)
_CMP_IMM_RE = re.compile(r"^[a-z0-9]+,\s*#(0x[0-9a-fA-F]+|\d+)$")
_MOV_IMM_RE = re.compile(r"^[a-z0-9]+,\s*#(0x[0-9a-fA-F]+|\d+)$")
_BRANCH_TARGET_RE = re.compile(r"#(0x[0-9a-fA-F]+|\d+)$")


def _disasm_annotated(
    func_va: int,
    report: AnalysisReport,
    addr_space: AddressSpace,
    disasm: DisassemblerBackend,
    max_insns: int = 240,
) -> List[Dict[str, str]]:
    fn = report.functions.get(func_va)
    if fn is None:
        return []
    span = max(min(fn.size, 0x4000), 16)
    raw = addr_space.read_bytes(fn.address, span)
    if not raw:
        return []
    xrefs_by_src: Dict[int, List[XRef]] = {}
    for xr in report.xrefs:
        if xr.source_func == func_va:
            xrefs_by_src.setdefault(xr.source_addr, []).append(xr)

    rows: List[Dict[str, str]] = []
    for ins in disasm.disasm_range(raw, fn.address, fn.isa, detail=False, count=max_insns):
        if ins.address >= fn.end_address and fn.size > 0:
            break
        anns: List[str] = []
        for xr in xrefs_by_src.get(ins.address, []):
            if xr.xref_type == XRefType.STRING_REF:
                anns.append(f'STR "{xr.target_preview[:55]}"')
            elif xr.xref_type in (XRefType.CALL, XRefType.BRANCH, XRefType.FUNC_PTR):
                tfn = report.functions.get(xr.target_addr)
                anns.append(f"{xr.xref_type.value} -> {tfn.name if tfn else hex(xr.target_addr)}")
            elif xr.xref_type == XRefType.DATA_REF:
                anns.append(f"DATA 0x{xr.target_addr:08x}")
        rows.append(
            {
                "address": f"0x{ins.address:08x}",
                "addr_int": str(ins.address),
                "bytes": ins.bytes.hex(),
                "mnemonic": ins.mnemonic,
                "operands": ins.op_str,
                "annotation": " ; ".join(anns),
            }
        )
    return rows


def _context_window(rows: List[Dict[str, str]], target_addr: int, radius: int = 4) -> List[Dict[str, str]]:
    idx = -1
    for i, r in enumerate(rows):
        if int(r["addr_int"]) == target_addr:
            idx = i
            break
    if idx < 0:
        return []
    lo = max(0, idx - radius)
    hi = min(len(rows), idx + radius + 1)
    out: List[Dict[str, str]] = []
    for r in rows[lo:hi]:
        out.append(
            {
                "address": r["address"],
                "bytes": r["bytes"],
                "mnemonic": r["mnemonic"],
                "operands": r["operands"],
                "annotation": r["annotation"],
            }
        )
    return out


def _find_storage_boot_dispatcher(
    report: AnalysisReport,
    role_map: Dict[str, SubsystemFinding],
) -> Optional[int]:
    boot_hdr = role_map.get("boot_linux_from_storage")
    rec_hdr = role_map.get("recovery_load")
    boot_linux = role_map.get("boot_linux")
    app_init = role_map.get("boot_app_init")

    boot_hdr_va = boot_hdr.address if boot_hdr else None
    rec_hdr_va = rec_hdr.address if rec_hdr else None
    boot_linux_va = boot_linux.address if boot_linux else None
    app_init_va = app_init.address if app_init else None

    if boot_hdr_va is not None and boot_hdr_va in report.functions and is_modern_oppo_lk(report):
        role_fn = report.functions[boot_hdr_va]
        role_strs = " ".join(role_fn.string_refs).lower()
        if "oppo_boot_mode=%d" in role_strs or (
            "load recovery image" in role_strs and "load boot image" in role_strs and "load factory image" in role_strs
        ):
            return boot_hdr_va

    best_va: Optional[int] = None
    best_score = 0
    for va, fn in report.functions.items():
        if va in (boot_hdr_va, rec_hdr_va, boot_linux_va):
            continue
        score = 0
        callees = set(fn.callees)
        if boot_hdr_va and boot_hdr_va in callees:
            score += 4
        if rec_hdr_va and rec_hdr_va in callees:
            score += 4
        if boot_linux_va and boot_linux_va in callees:
            score += 4
        if app_init_va and app_init_va in fn.callers:
            score += 3
        if any("load boot.img" in s.lower() or "bootimg" in s.lower() for s in fn.string_refs):
            score += 2
        if score > best_score and score >= 6:
            best_score = score
            best_va = va

    if best_va is not None:
        fn = report.functions[best_va]
        if fn.name_confidence == ConfidenceLevel.UNKNOWN:
            fn.name = "inferred_boot_linux_from_storage"
            fn.name_confidence = ConfidenceLevel.INFERRED
            fn.evidence.append(
                Evidence(
                    "phase2_call_graph",
                    "Calls Android boot/recovery image loaders and hands off to boot_linux",
                    best_va,
                    0.9,
                )
            )
    return best_va


def _find_boot_menu_gate(
    report: AnalysisReport,
    menu_va: Optional[int],
) -> Optional[int]:
    if menu_va is None or menu_va not in report.functions:
        return None
    menu_fn = report.functions[menu_va]
    if not menu_fn.callers:
        return None
    best_va: Optional[int] = None
    best_score = -1
    for c_va in menu_fn.callers:
        cfn = report.functions.get(c_va)
        if cfn is None:
            continue
        score = 0
        if any("boot menu" in s.lower() or "special keys" in s.lower() for s in cfn.string_refs):
            score += 5
        if len(cfn.callees) >= 3:
            score += 2
        if score > best_score:
            best_score = score
            best_va = c_va
    if best_va is not None:
        gfn = report.functions[best_va]
        if gfn.name_confidence == ConfidenceLevel.UNKNOWN:
            gfn.name = "inferred_boot_menu_gate"
            gfn.name_confidence = ConfidenceLevel.INFERRED
            gfn.evidence.append(
                Evidence(
                    "phase2_boot_menu_gate",
                    f"Direct caller gating entry into boot_mode_menu_select (0x{menu_va:08x})",
                    best_va,
                    0.9,
                )
            )
    return best_va


def _resolve_got_or_data_var(
    ref_va: int,
    addr_space: AddressSpace,
    arch: Architecture,
) -> Optional[int]:
    ptr = addr_space.read_ptr(ref_va, arch)
    if ptr is None:
        return None
    base = addr_space.base_address
    if base <= ptr < base + 0x2000000:
        return ptr
    return ref_va


def _analyze_boot_mode_variable(
    report: AnalysisReport,
    addr_space: AddressSpace,
    disasm: DisassemblerBackend,
    boot_select_va: Optional[int],
    app_init_va: Optional[int],
    storage_loader_va: Optional[int],
    platform_init_va: Optional[int],
) -> BootModeVariableInfo:
    info = BootModeVariableInfo()
    if is_modern_oppo_lk(report):
        modern_var = discover_modern_boot_mode_variable(
            report,
            addr_space,
            disasm,
            boot_select_va=boot_select_va,
            app_init_va=app_init_va,
            storage_loader_va=storage_loader_va,
        )
        if modern_var is not None:
            return modern_var
    ref_counts: Counter[int] = Counter()
    writers: Set[int] = set()
    readers: Set[int] = set()
    ev_list: List[Evidence] = []

    target_funcs = [
        ("boot_mode_select", boot_select_va),
        ("boot_app_init", app_init_va),
        ("boot_linux_from_storage", storage_loader_va),
        ("platform_init", platform_init_va),
    ]

    for role_lbl, fva in target_funcs:
        if fva is None or fva not in report.functions:
            continue
        rows = _disasm_annotated(fva, report, addr_space, disasm, max_insns=220)
        recent_data_refs: List[Tuple[int, int]] = []
        recent_mov_imms: List[Tuple[int, int]] = []

        for r in rows:
            ins_va = int(r["addr_int"])
            mnem = r["mnemonic"]
            op = r["operands"]
            ann = r["annotation"]

            m_data = re.search(r"DATA 0x([0-9a-fA-F]+)", ann)
            if m_data:
                d_va = int(m_data.group(1), 16)
                recent_data_refs.append((ins_va, d_va))
                recent_data_refs = recent_data_refs[-4:]

            if mnem in ("mov", "movs", "mov.w", "movz"):
                mm = _MOV_IMM_RE.match(op)
                if mm:
                    val = int(mm.group(1), 0)
                    recent_mov_imms.append((ins_va, val))
                    recent_mov_imms = recent_mov_imms[-4:]

            if mnem in ("str", "str.w") and recent_data_refs and recent_mov_imms:
                last_d_ins, d_va = recent_data_refs[-1]
                last_m_ins, m_val = recent_mov_imms[-1]
                if ins_va - last_d_ins <= 16 and ins_va - last_m_ins <= 16 and m_val in (0x63, 0x64):
                    ref_counts[d_va] += 3
                    writers.add(fva)
                    if m_val == 0x63:
                        info.fastboot_value = 0x63
                    elif m_val == 0x64:
                        info.download_value = 0x64
                    ev_list.append(
                        Evidence(
                            "boot_mode_write",
                            f"{role_lbl} (0x{fva:08x}) writes mode value 0x{m_val:x} ({m_val}) via 0x{d_va:08x}",
                            ins_va,
                            0.95,
                        )
                    )

            if mnem in ("cmp", "cmp.w"):
                mc = _CMP_IMM_RE.match(op)
                if mc and recent_data_refs:
                    val = int(mc.group(1), 0)
                    last_d_ins, d_va = recent_data_refs[-1]
                    if ins_va - last_d_ins <= 24:
                        if val == 0x63 and role_lbl == "boot_app_init":
                            ref_counts[d_va] += 4
                            readers.add(fva)
                            info.fastboot_value = 0x63
                            ev_list.append(
                                Evidence(
                                    "boot_mode_fastboot_cmp",
                                    f"app_mt_boot_init compares g_boot_mode against 0x63 (99=FASTBOOT) via 0x{d_va:08x}",
                                    ins_va,
                                    1.0,
                                )
                            )
                        elif val == 0x64 and role_lbl == "platform_init":
                            info.download_value = 0x64
                            ev_list.append(
                                Evidence(
                                    "boot_mode_download_cmp",
                                    f"platform_init compares mode against 0x64 (100=DOWNLOAD) via 0x{d_va:08x}",
                                    ins_va,
                                    0.8,
                                )
                            )
                        elif role_lbl == "boot_linux_from_storage" and 1 <= val <= 15:
                            ref_counts[d_va] += 3
                            readers.add(fva)
                            if info.recovery_value is None:
                                info.recovery_value = val
                            ev_list.append(
                                Evidence(
                                    "boot_mode_recovery_cmp",
                                    f"boot_linux_from_storage compares g_boot_mode against #{val} (RECOVERY_BOOT) via 0x{d_va:08x}",
                                    ins_va,
                                    0.95,
                                )
                            )

    if ref_counts:
        top_ref, _ = ref_counts.most_common(1)[0]
        info.ref_address = top_ref
        info.variable_address = _resolve_got_or_data_var(top_ref, addr_space, report.arch.architecture)
        info.writer_functions = sorted(writers)
        info.reader_functions = sorted(readers)
        info.evidence = ev_list
        distinct_funcs = len(writers | readers)
        info.confidence = ConfidenceLevel.CONFIRMED if distinct_funcs >= 2 else ConfidenceLevel.INFERRED

    return info


def _build_init_timeline(
    report: AnalysisReport,
    addr_space: AddressSpace,
    disasm: DisassemblerBackend,
    platform_early_va: Optional[int],
    platform_init_va: Optional[int],
    boot_select_va: Optional[int],
) -> List[InitSequenceItem]:
    items: List[InitSequenceItem] = []
    order = 1

    def _scan_orch(orch_va: int, is_early: bool) -> None:
        nonlocal order
        rows = _disasm_annotated(orch_va, report, addr_space, disasm, max_insns=260)
        seen_boot_select = False
        pending_calls: List[Tuple[int, int, str]] = []

        seen_norm: Set[str] = set()
        for r in rows:
            ins_va = int(r["addr_int"])
            ann = r["annotation"]
            m_call = re.search(r"CALL -> ([^\s;]+)", ann)
            if m_call:
                call_xrs = [
                    x for x in report.xrefs
                    if x.source_func == orch_va and x.source_addr == ins_va and x.xref_type == XRefType.CALL
                ]
                if call_xrs:
                    tgt = call_xrs[0].target_addr
                    tfn = report.functions.get(tgt)
                    if tfn and len(tfn.callers) <= 15:
                        pending_calls.append((ins_va, tgt, tfn.name))
                        if tgt == boot_select_va:
                            seen_boot_select = True
                            seen_norm.add("boot_mode_select")
                            items.append(
                                InitSequenceItem(
                                    order=order,
                                    orchestrator_func=orch_va,
                                    call_site=ins_va,
                                    target_addr=tgt,
                                    target_name=tfn.name,
                                    label="boot_mode_select",
                                    relative_to_boot_mode_select="AT",
                                )
                            )
                            order += 1
                            pending_calls.clear()
                        elif tfn.name_confidence != ConfidenceLevel.UNKNOWN and not tfn.name.startswith("sub_"):
                            lbl = tfn.name.replace("inferred_", "")
                            norm = re.sub(r"[\s_]+", "_", lbl.lower())
                            rel = "BEFORE" if (is_early or not seen_boot_select) else "AFTER"
                            if norm not in seen_norm and not any(it.call_site == ins_va for it in items):
                                seen_norm.add(norm)
                                items.append(
                                    InitSequenceItem(
                                        order=order,
                                        orchestrator_func=orch_va,
                                        call_site=ins_va,
                                        target_addr=tgt,
                                        target_name=tfn.name,
                                        label=lbl,
                                        relative_to_boot_mode_select=rel,
                                    )
                                )
                                order += 1

            m_prof = _PROFILE_LABEL_RE.search(ann)
            if m_prof and pending_calls:
                lbl = m_prof.group(1).strip()
                norm = re.sub(r"[\s_]+", "_", lbl.lower())
                c_ins, c_tgt, c_name = pending_calls[-1]
                if norm not in seen_norm and not any(it.call_site == c_ins for it in items):
                    seen_norm.add(norm)
                    rel = "BEFORE" if (is_early or not seen_boot_select) else "AFTER"
                    items.append(
                        InitSequenceItem(
                            order=order,
                            orchestrator_func=orch_va,
                            call_site=c_ins,
                            target_addr=c_tgt,
                            target_name=c_name,
                            label=lbl,
                            relative_to_boot_mode_select=rel,
                        )
                    )
                    order += 1
                pending_calls.clear()

    if platform_early_va is not None and platform_early_va in report.functions:
        _scan_orch(platform_early_va, is_early=True)
    if platform_init_va is not None and platform_init_va in report.functions:
        _scan_orch(platform_init_va, is_early=False)
    return items


def _analyze_boot_menu_gate_details(
    report: AnalysisReport,
    addr_space: AddressSpace,
    disasm: DisassemblerBackend,
    gate_va: Optional[int],
    menu_va: Optional[int],
) -> Dict[str, Optional[int]]:
    details: Dict[str, Optional[int]] = {
        "menu_call_site": None,
        "menu_entry_block_addr": None,
        "pre_menu_wrapper": None,
        "post_menu_wrapper": None,
        "key_detect_func": None,
        "timeout_branch_addr": None,
        "key_loop_branch_addr": None,
    }
    if gate_va is None or menu_va is None:
        return details
    if gate_va not in report.functions or menu_va not in report.functions:
        return details

    gate_fn = report.functions[gate_va]
    menu_fn = report.functions[menu_va]
    rows = _disasm_annotated(gate_va, report, addr_space, disasm, max_insns=120)

    call_seq: List[Tuple[int, int]] = []
    for r in rows:
        ins_va = int(r["addr_int"])
        if r["mnemonic"] in ("bl", "blx"):
            m = _BRANCH_TARGET_RE.search(r["operands"])
            if m:
                call_seq.append((ins_va, int(m.group(1), 0)))

    menu_idx = -1
    for i, (c_va, tgt) in enumerate(call_seq):
        if tgt == menu_va:
            menu_idx = i
            details["menu_call_site"] = c_va
            break

    if menu_idx >= 0:
        details["menu_entry_block_addr"] = details["menu_call_site"]
        if menu_idx > 0:
            prev_va, prev_tgt = call_seq[menu_idx - 1]
            if details["menu_call_site"] - prev_va <= 12:
                details["pre_menu_wrapper"] = prev_tgt
                details["menu_entry_block_addr"] = prev_va
        if menu_idx + 1 < len(call_seq):
            nxt_va, nxt_tgt = call_seq[menu_idx + 1]
            if nxt_va - details["menu_call_site"] <= 12:
                details["post_menu_wrapper"] = nxt_tgt

    shared_callees = set(gate_fn.callees) & set(menu_fn.callees)
    for c_va in shared_callees:
        cfn = report.functions.get(c_va)
        if cfn is not None and c_va not in (details["pre_menu_wrapper"], details["post_menu_wrapper"]):
            if len(cfn.callers) <= 40:
                details["key_detect_func"] = c_va
                if cfn.name_confidence == ConfidenceLevel.UNKNOWN:
                    cfn.name = "inferred_mtk_detect_key"
                    cfn.name_confidence = ConfidenceLevel.INFERRED
                    cfn.evidence.append(
                        Evidence(
                            "phase2_key_poll_intersection",
                            f"Shared callee polled inside both boot_menu_gate (0x{gate_va:08x}) and boot_mode_menu_select (0x{menu_va:08x})",
                            c_va,
                            0.9,
                        )
                    )
                break

    if details["menu_call_site"] is not None:
        for r in rows:
            ins_va = int(r["addr_int"])
            if ins_va >= details["menu_call_site"]:
                break
            mn = r["mnemonic"]
            if mn in ("bgt", "bge", "bhi", "bhs", "b.gt", "b.ge"):
                details["timeout_branch_addr"] = ins_va
            elif mn in ("beq", "cbz", "b.eq") and details["timeout_branch_addr"] is not None:
                m = _BRANCH_TARGET_RE.search(r["operands"])
                if m and int(m.group(1), 0) < ins_va:
                    details["key_loop_branch_addr"] = ins_va

    return details


def _collect_decision_branches(
    report: AnalysisReport,
    addr_space: AddressSpace,
    disasm: DisassemblerBackend,
    boot_select_va: Optional[int],
    gate_va: Optional[int],
    menu_va: Optional[int],
    app_init_va: Optional[int],
    storage_loader_va: Optional[int],
    fastboot_va: Optional[int],
    recovery_va: Optional[int],
    boot_linux_va: Optional[int],
    bm_var: BootModeVariableInfo,
) -> List[BootDecisionBranch]:
    branches: List[BootDecisionBranch] = []

    if boot_select_va and boot_select_va in report.functions:
        fn = report.functions[boot_select_va]
        rows = _disasm_annotated(boot_select_va, report, addr_space, disasm, max_insns=100)
        for r in rows:
            ins_va = int(r["addr_int"])
            mn = r["mnemonic"]
            if mn in ("bl", "blx", "b.w", "b"):
                m = _BRANCH_TARGET_RE.search(r["operands"])
                if not m:
                    continue
                tgt = int(m.group(1), 0)
                if tgt not in report.functions:
                    continue
                tfn = report.functions[tgt]
                if len(tfn.callers) > 20:
                    continue
                outcome = "Special boot-mode check"
                if gate_va and (tgt == gate_va or gate_va in tfn.callees):
                    outcome = "Checks boot menu trigger key -> enters boot_mode_menu_select"
                elif mn in ("b", "b.w") and tgt != boot_select_va:
                    outcome = "Fallback boot-mode check (recovery/normal boot)"
                branches.append(
                    BootDecisionBranch(
                        function_addr=boot_select_va,
                        function_name=fn.name,
                        instruction_addr=ins_va,
                        condition=f"{mn} {r['operands']}",
                        target_addr=tgt,
                        target_name=tfn.name,
                        outcome=outcome,
                        confidence=fn.name_confidence,
                    )
                )

    if app_init_va and app_init_va in report.functions:
        fn = report.functions[app_init_va]
        rows = _disasm_annotated(app_init_va, report, addr_space, disasm, max_insns=100)
        fb_val = bm_var.fastboot_value if bm_var.fastboot_value is not None else 0x63
        for r in rows:
            ins_va = int(r["addr_int"])
            mn = r["mnemonic"]
            if mn in ("cmp", "cmp.w") and f"#0x{fb_val:x}" in r["operands"].lower():
                branches.append(
                    BootDecisionBranch(
                        function_addr=app_init_va,
                        function_name=fn.name,
                        instruction_addr=ins_va,
                        condition=f"g_boot_mode == 0x{fb_val:x} ({fb_val} = FASTBOOT)",
                        target_addr=fastboot_va,
                        target_name=report.functions[fastboot_va].name if fastboot_va in report.functions else "fastboot_init",
                        outcome="If equal -> enter fastboot_init + udc_start; else -> boot_linux_from_storage",
                        confidence=ConfidenceLevel.CONFIRMED if bm_var.confidence == ConfidenceLevel.CONFIRMED else ConfidenceLevel.INFERRED,
                    )
                )

    if storage_loader_va and storage_loader_va in report.functions:
        fn = report.functions[storage_loader_va]
        rows = _disasm_annotated(storage_loader_va, report, addr_space, disasm, max_insns=120)
        rec_val = bm_var.recovery_value
        for r in rows:
            ins_va = int(r["addr_int"])
            mn = r["mnemonic"]
            if rec_val is not None and mn in ("cmp", "cmp.w") and (
                f"#{rec_val}" in r["operands"] or f"#0x{rec_val:x}" in r["operands"].lower()
            ):
                branches.append(
                    BootDecisionBranch(
                        function_addr=storage_loader_va,
                        function_name=fn.name,
                        instruction_addr=ins_va,
                        condition=f"g_boot_mode == {rec_val} (RECOVERY_BOOT)",
                        target_addr=recovery_va,
                        target_name=report.functions[recovery_va].name if recovery_va in report.functions else "recovery_load",
                        outcome="If equal -> load RECOVERY image; else -> load BOOTIMG (Android system)",
                        confidence=ConfidenceLevel.CONFIRMED if recovery_va else ConfidenceLevel.INFERRED,
                    )
                )
                break
        if boot_linux_va and boot_linux_va in report.functions:
            branches.append(
                BootDecisionBranch(
                    function_addr=storage_loader_va,
                    function_name=fn.name,
                    instruction_addr=storage_loader_va,
                    condition="After kernel + ramdisk load",
                    target_addr=boot_linux_va,
                    target_name=report.functions[boot_linux_va].name,
                    outcome="Final handoff to Android Linux kernel (boot_linux)",
                    confidence=report.functions[boot_linux_va].name_confidence,
                )
            )

    return branches


def _build_reusable_inventory(
    report: AnalysisReport,
    role_map: Dict[str, SubsystemFinding],
    gate_details: Dict[str, Optional[int]],
    storage_loader_va: Optional[int],
) -> List[ReusableFunctionEntry]:
    entries: List[ReusableFunctionEntry] = []

    def _from_role(cap: str, role: str, notes: str) -> None:
        f = role_map.get(role)
        if f and f.address is not None:
            entries.append(
                ReusableFunctionEntry(
                    capability=cap,
                    address=f.address,
                    function_name=f.function_name,
                    isa=f.isa,
                    confidence=f.confidence,
                    reusable=True,
                    usage_notes=notes,
                    evidence=list(f.evidence[:2]),
                )
            )
        else:
            entries.append(
                ReusableFunctionEntry(
                    capability=cap,
                    address=None,
                    function_name=None,
                    isa=None,
                    confidence=ConfidenceLevel.UNKNOWN,
                    reusable=False,
                    usage_notes=f"Not verified statically; {notes}",
                )
            )

    def _from_va(cap: str, va: Optional[int], notes: str) -> None:
        if va is not None and va in report.functions:
            fn = report.functions[va]
            entries.append(
                ReusableFunctionEntry(
                    capability=cap,
                    address=va,
                    function_name=fn.name,
                    isa=fn.isa,
                    confidence=fn.name_confidence,
                    reusable=True,
                    usage_notes=notes,
                    evidence=list(fn.evidence[:2]),
                )
            )
        else:
            entries.append(
                ReusableFunctionEntry(
                    capability=cap,
                    address=None,
                    function_name=None,
                    isa=None,
                    confidence=ConfidenceLevel.UNKNOWN,
                    reusable=False,
                    usage_notes=f"Not located; {notes}",
                )
            )

    _from_role("built_in_3_option_boot_menu", "boot_mode_menu_select", "Interactive Recovery / Fastboot / Normal menu already present in LK")
    _from_va("watchdog_disable_before_menu", gate_details.get("pre_menu_wrapper"), "Called immediately before boot_mode_menu_select to prevent WDT reset while waiting for user input")
    _from_va("watchdog_restore_after_menu", gate_details.get("post_menu_wrapper"), "Called immediately after boot_mode_menu_select to re-enable watchdog protection")
    _from_role("framebuffer_text_output", "video_printf", "Renders menu text directly onto LK display framebuffer")
    _from_va("hardware_key_poll", gate_details.get("key_detect_func"), "Polls hardware buttons (Volume Up / Volume Down) in boot menu")
    _from_role("power_key_detect", "key_detect", "PMIC power button state detection")
    _from_va("android_boot_dispatcher", storage_loader_va, "Loads BOOTIMG or RECOVERY based on g_boot_mode and jumps to boot_linux")
    _from_role("fastboot_entry", "fastboot_init", "Enters Fastboot protocol when g_boot_mode == FASTBOOT")
    _from_role("usb_device_start", "usb_udc_init", "Starts USB Device Controller for Fastboot communication")
    _from_role("kernel_handoff", "boot_linux", "Final ATAGS/FDT setup and jump into Linux kernel")
    _from_role("pmic_hardware_init", "pmic_init", "Already executed during platform_early_init — DO NOT double-initialize")
    _from_role("battery_charging_init", "battery_init", "Battery CLV / charging init — preserve execution order, DO NOT double-initialize")

    return entries


def _rank_integration_candidates(
    report: AnalysisReport,
    addr_space: AddressSpace,
    disasm: DisassemblerBackend,
    gate_va: Optional[int],
    menu_va: Optional[int],
    gate_details: Dict[str, Optional[int]],
    boot_select_va: Optional[int],
    app_init_va: Optional[int],
    init_timeline: List[InitSequenceItem],
) -> List[IntegrationPointCandidate]:
    candidates: List[IntegrationPointCandidate] = []
    pre_init = [it.label for it in init_timeline if it.relative_to_boot_mode_select == "BEFORE"]
    post_init = [it.label for it in init_timeline if it.relative_to_boot_mode_select == "AFTER"]

    modern_hook = None
    if gate_va is None and menu_va is None and is_modern_oppo_lk(report):
        modern_hook = discover_modern_hook(
            report,
            addr_space,
            disasm,
            boot_select_va=boot_select_va,
            app_init_va=app_init_va,
        )
        if modern_hook is None:
            modern_hook = discover_direct_menu_hook(
                report,
                addr_space,
                disasm,
                boot_select_va=boot_select_va,
                app_init_va=app_init_va,
            )

    if modern_hook is not None and modern_hook.function_addr in report.functions:
        bfn = report.functions[modern_hook.function_addr]
        cfg_insns = decode_cfg_function(modern_hook.function_addr, report, addr_space, disasm)
        ctx_rows: List[Dict[str, str]] = []
        for item in cfg_insns:
            if abs(item.address - modern_hook.site_addr) <= 0x20:
                ctx_rows.append(
                    {
                        "address": f"0x{item.address:08x}",
                        "bytes": item.bytes.hex(),
                        "mnemonic": item.mnemonic,
                        "operands": item.op_str,
                        "annotation": "",
                    }
                )
        candidates.append(
            IntegrationPointCandidate(
                rank=len(candidates) + 1,
                strategy="MODERN_TEXT_BOOT_MENU",
                function_addr=modern_hook.function_addr,
                function_name=bfn.name,
                integration_addr=modern_hook.site_addr,
                file_offset=addr_space.va_to_file_offset(modern_hook.site_addr),
                isa=bfn.isa,
                confidence=bfn.boundary_confidence,
                original_bytes_hex=modern_hook.original_bytes.hex(),
                original_instruction=modern_hook.original_instruction,
                context_disassembly=ctx_rows,
                pre_initialized_subsystems=pre_init or ["pmic", "display", "text_console", "keypad", "battery", "backlight"],
                post_initialized_subsystems=post_init,
                preserved_mechanisms=[
                    "Complete platform_init (display, text console, keypad, battery, backlight, logo)",
                    "All early boot-mode checks in the modern boot-mode selector",
                    "Kernel power-off charging detection and its early return",
                    "Recovery, fastboot, factory, meta, alarm, and other non-normal g_boot_mode values",
                    "Existing g_boot_mode dispatch in app_mt_boot_init and mt_boot",
                ],
                rationale=(
                    f"The modern LK profile has no interactive built-in boot_mode_menu_select. The boot application "
                    f"initializer reads g_boot_mode at 0x{modern_hook.site_addr:08x} inside 0x{modern_hook.function_addr:08x} "
                    f"and dispatches only after platform_init has completed display, backlight, battery and keypad setup. "
                    f"Replacing the two-instruction g_boot_mode load with a 4-byte BL to an injected old-style text menu "
                    f"allows Recovery / Fastboot / Normal selection on normal boot while leaving non-normal modes unchanged."
                ),
                caveats=[
                    "Injected text menu payload is placed in an executable legacy unlock/menu helper code region outside the boot path.",
                    "Menu is shown only when g_boot_mode is NORMAL; hardware verification is required.",
                ],
                suggested_target_addr=None,
            )
        )

    if gate_va is not None and menu_va is not None and gate_va in report.functions:
        gfn = report.functions[gate_va]
        rows = _disasm_annotated(gate_va, report, addr_space, disasm, max_insns=120)
        site_va = gate_details.get("timeout_branch_addr") or gate_details.get("key_loop_branch_addr") or gate_details.get("menu_call_site")
        if site_va is not None:
            site_row = next((r for r in rows if int(r["addr_int"]) == site_va), None)
            if site_row is not None:
                candidates.append(
                    IntegrationPointCandidate(
                        rank=len(candidates) + 1,
                        strategy="BUILT_IN_MENU_KEY_GATE",
                        function_addr=gate_va,
                        function_name=gfn.name,
                        integration_addr=site_va,
                        file_offset=addr_space.va_to_file_offset(site_va),
                        isa=gfn.isa,
                        confidence=gfn.boundary_confidence,
                        original_bytes_hex=site_row["bytes"],
                        original_instruction=f"{site_row['mnemonic']} {site_row['operands']}".strip(),
                        context_disassembly=_context_window(rows, site_va, radius=5),
                        pre_initialized_subsystems=pre_init or ["pmic", "storage", "display", "keypad", "backlight"],
                        post_initialized_subsystems=post_init,
                        preserved_mechanisms=[
                            "META mode detection",
                            "RTC fastboot trigger (adb reboot bootloader)",
                            "Factory / Alarm / KPOC early checks",
                            "Watchdog disable before menu & re-enable after menu",
                            "Existing 3-option Recovery / Fastboot / Normal boot menu",
                            "Post-menu battery_init & kernel/fastboot dispatch via g_boot_mode",
                        ],
                        rationale=(
                            f"Safest minimal-footprint integration point: LK already contains a full 3-option "
                            f"interactive boot menu at 0x{menu_va:08x} wrapped with watchdog protection inside "
                            f"0x{gate_va:08x}. Modifying the key-wait timeout gate enters the built-in menu "
                            f"automatically without injecting external UI code or duplicating hardware init."
                        ),
                        caveats=[
                            f"Verify in Phase 5 that post-boot_mode_select steps ({', '.join(post_init) or 'battery_init'}) behave safely during Power-Off Charging (KPOC) so charger-only boot is not blocked."
                        ],
                        suggested_target_addr=gate_details.get("menu_entry_block_addr"),
                    )
                )

    if modern_hook is None and boot_select_va is not None and boot_select_va in report.functions:
        bfn = report.functions[boot_select_va]
        rows = _disasm_annotated(boot_select_va, report, addr_space, disasm, max_insns=100)
        tail_row = None
        for r in rows:
            if r["mnemonic"] in ("b", "b.w") and "BRANCH ->" in r["annotation"]:
                tail_row = r
                break
        if tail_row is None and rows:
            tail_row = rows[-1]
        if tail_row is not None:
            site_va = int(tail_row["addr_int"])
            candidates.append(
                IntegrationPointCandidate(
                    rank=len(candidates) + 1,
                    strategy="BOOT_MODE_SELECT_FALLBACK",
                    function_addr=boot_select_va,
                    function_name=bfn.name,
                    integration_addr=site_va,
                    file_offset=addr_space.va_to_file_offset(site_va),
                    isa=bfn.isa,
                    confidence=bfn.boundary_confidence,
                    original_bytes_hex=tail_row["bytes"],
                    original_instruction=f"{tail_row['mnemonic']} {tail_row['operands']}".strip(),
                    context_disassembly=_context_window(rows, site_va, radius=5),
                    pre_initialized_subsystems=pre_init,
                    post_initialized_subsystems=post_init,
                    preserved_mechanisms=[
                        "All early boot_mode_select checks (META, RTC fastboot, alarm/factory)",
                        "Original g_boot_mode dispatch in app_mt_boot_init",
                    ],
                    rationale=(
                        f"Runs at the end of boot_mode_select (0x{boot_select_va:08x}) only when no special "
                        f"boot mode was triggered. Suitable if inserting a custom trampoline to a new menu handler."
                    ),
                    caveats=[
                        "Requires a verified code cave if custom menu logic is needed.",
                        "Must explicitly disable/re-enable watchdog if waiting indefinitely for button input.",
                    ],
                )
            )

    if modern_hook is None and app_init_va is not None and app_init_va in report.functions:
        afn = report.functions[app_init_va]
        rows = _disasm_annotated(app_init_va, report, addr_space, disasm, max_insns=100)
        cmp_row = next((r for r in rows if r["mnemonic"] in ("cmp", "cmp.w") and "#0x63" in r["operands"].lower()), None)
        if cmp_row is not None:
            site_va = int(cmp_row["addr_int"])
            candidates.append(
                IntegrationPointCandidate(
                    rank=len(candidates) + 1,
                    strategy="MT_BOOT_DISPATCH_HOOK",
                    function_addr=app_init_va,
                    function_name=afn.name,
                    integration_addr=site_va,
                    file_offset=addr_space.va_to_file_offset(site_va),
                    isa=afn.isa,
                    confidence=afn.boundary_confidence,
                    original_bytes_hex=cmp_row["bytes"],
                    original_instruction=f"{cmp_row['mnemonic']} {cmp_row['operands']}".strip(),
                    context_disassembly=_context_window(rows, site_va, radius=5),
                    pre_initialized_subsystems=pre_init + post_init,
                    post_initialized_subsystems=["fastboot_init / boot_linux_from_storage"],
                    preserved_mechanisms=[
                        "Complete platform_init including PMIC, display, keypad, AND battery_init/KPOC already finished",
                        "Original fastboot_init and boot_linux_from_storage routines untouched",
                    ],
                    rationale=(
                        f"Executes inside app_mt_boot_init (0x{app_init_va:08x}) right before dispatching between "
                        f"Fastboot and boot_linux_from_storage. All platform hardware including battery_init is already ready."
                    ),
                    caveats=[
                        "Requires checking g_boot_mode so RTC fastboot / KPOC / recovery commands are not overridden.",
                        "Requires verified branch trampoline and code cave.",
                    ],
                )
            )

    return candidates


def _render_diagrams(
    report: AnalysisReport,
    recon: BootFlowReconstruction,
    role_map: Dict[str, SubsystemFinding],
) -> Tuple[str, str]:
    def _lbl(va: Optional[int], fallback: str) -> str:
        if va is None:
            return f"{fallback} [UNKNOWN]"
        fn = report.functions.get(va)
        name = fn.name if fn else fallback
        conf = fn.name_confidence.value if fn else "UNKNOWN"
        return f"{name} @ 0x{va:08x} [{conf}]"

    kmain_va = role_map["kmain"].address if "kmain" in role_map else None
    bs2_va = role_map["bootstrap2"].address if "bootstrap2" in role_map else None
    pinit_va = role_map["platform_init"].address if "platform_init" in role_map else None
    apps_va = role_map["apps_init"].address if "apps_init" in role_map else None
    bm = recon.boot_mode_var
    fb_v = bm.fastboot_value if bm.fastboot_value is not None else "?"
    rec_v = bm.recovery_value if bm.recovery_value is not None else "?"
    gm_s = f"0x{bm.variable_address:08x}" if bm.variable_address is not None else "UNKNOWN"

    ascii_lines = [
        "========================================================================",
        " PHASE TWO: RECONSTRUCTED MEDIATEK LK BOOT EXECUTION FLOW",
        "========================================================================",
        f"  [1] {_lbl(report.base_info.entry_point, '_start')}",
        "        |",
        f"  [2] {_lbl(kmain_va, 'kmain')}  (platform_early_init -> PMIC / UART / WDT)",
        "        |",
        f"  [3] {_lbl(bs2_va, 'bootstrap2')}",
        "        |",
        f"  [4] {_lbl(pinit_va, 'platform_init')}",
        "        |   (Storage -> ENV -> Display/Logo -> Keypad/Backlight)",
        f"        +--> [4a] {_lbl(recon.boot_decision_function, 'boot_mode_select')}",
        f"        |          +--> [4b] {_lbl(recon.boot_menu_gate_function, 'boot_menu_gate')}",
        f"        |          |          +--> {_lbl(recon.built_in_boot_menu_function, 'boot_mode_menu_select')}",
        f"        |          |               sets g_boot_mode ({gm_s}): Recovery={rec_v} / Fastboot={fb_v} / Normal=0",
        "        |   (Post boot_mode_select: battery_init / CLV / show_logo)",
        "        |",
        f"  [5] {_lbl(apps_va, 'apps_init')}",
        "        |",
        f"  [6] {_lbl(recon.normal_boot_entry, 'app_mt_boot_init')}",
        f"        +--> if g_boot_mode == {fb_v} (FASTBOOT):",
        f"        |       {_lbl(recon.fastboot_entry, 'fastboot_init')} -> udc_start",
        "        |",
        "        +--> else:",
        f"                {_lbl(recon.kernel_storage_loader, 'boot_linux_from_storage')}",
        f"                  +--> if g_boot_mode == {rec_v} (RECOVERY): {_lbl(recon.recovery_loader, 'recovery_load')}",
        "                  +--> else (NORMAL SYSTEM):               mboot_android_load_bootimg_hdr",
        "                  |",
        f"                {_lbl(recon.kernel_handoff_function, 'boot_linux')} (Final Linux Kernel Handoff)",
        "========================================================================",
    ]

    mermaid_lines = [
        "```mermaid",
        "flowchart TD",
        f'    S1["1. {_lbl(report.base_info.entry_point, "_start")}"]',
        f'    S2["2. {_lbl(kmain_va, "kmain")}"]',
        f'    S3["3. {_lbl(bs2_va, "bootstrap2")}"]',
        f'    S4["4. {_lbl(pinit_va, "platform_init")}"]',
        f'    S4A["4a. {_lbl(recon.boot_decision_function, "boot_mode_select")}"]',
        f'    S4B["4b. {_lbl(recon.boot_menu_gate_function, "boot_menu_gate")}"]',
        f'    S4M["Built-in Menu: {_lbl(recon.built_in_boot_menu_function, "boot_mode_menu_select")}"]',
        f'    S5["5. {_lbl(apps_va, "apps_init")}"]',
        f'    S6["6. {_lbl(recon.normal_boot_entry, "app_mt_boot_init")}"]',
        f'    FB["Fastboot: {_lbl(recon.fastboot_entry, "fastboot_init")}"]',
        f'    BLFS["Storage Load: {_lbl(recon.kernel_storage_loader, "boot_linux_from_storage")}"]',
        f'    REC["Recovery Load: {_lbl(recon.recovery_loader, "recovery_load")}"]',
        f'    KERN["Kernel Handoff: {_lbl(recon.kernel_handoff_function, "boot_linux")}"]',
        "    S1 --> S2 --> S3 --> S4",
        "    S4 --> S4A --> S4B --> S4M",
        "    S4 --> S5 --> S6",
        f'    S6 -->|"g_boot_mode == {fb_v}"| FB',
        f'    S6 -->|"g_boot_mode != {fb_v}"| BLFS',
        f'    BLFS -->|"g_boot_mode == {rec_v}"| REC --> KERN',
        '    BLFS -->|"NORMAL_BOOT"| KERN',
        "```",
    ]
    return "\n".join(ascii_lines), "\n".join(mermaid_lines)


def reconstruct_boot_flow(
    report: AnalysisReport,
    addr_space: AddressSpace,
    disasm: DisassemblerBackend,
) -> BootFlowReconstruction:
    role_map = {f.role: f for f in report.subsystem_findings}

    platform_early_va = role_map["platform_early_init"].address if "platform_early_init" in role_map else None
    platform_init_va = role_map["platform_init"].address if "platform_init" in role_map else None
    boot_select_va = role_map["boot_mode_select"].address if "boot_mode_select" in role_map else None
    menu_va = role_map["boot_mode_menu_select"].address if "boot_mode_menu_select" in role_map else None
    app_init_va = role_map["boot_app_init"].address if "boot_app_init" in role_map else None
    recovery_va = role_map["recovery_load"].address if "recovery_load" in role_map else None
    fastboot_va = role_map["fastboot_init"].address if "fastboot_init" in role_map else None
    boot_linux_va = role_map["boot_linux"].address if "boot_linux" in role_map else None

    storage_loader_va = _find_storage_boot_dispatcher(report, role_map)
    gate_va = _find_boot_menu_gate(report, menu_va)
    gate_details = _analyze_boot_menu_gate_details(report, addr_space, disasm, gate_va, menu_va)

    bm_var = _analyze_boot_mode_variable(
        report=report,
        addr_space=addr_space,
        disasm=disasm,
        boot_select_va=boot_select_va,
        app_init_va=app_init_va,
        storage_loader_va=storage_loader_va,
        platform_init_va=platform_init_va,
    )

    init_timeline = _build_init_timeline(
        report=report,
        addr_space=addr_space,
        disasm=disasm,
        platform_early_va=platform_early_va,
        platform_init_va=platform_init_va,
        boot_select_va=boot_select_va,
    )

    decision_branches = _collect_decision_branches(
        report=report,
        addr_space=addr_space,
        disasm=disasm,
        boot_select_va=boot_select_va,
        gate_va=gate_va,
        menu_va=menu_va,
        app_init_va=app_init_va,
        storage_loader_va=storage_loader_va,
        fastboot_va=fastboot_va,
        recovery_va=recovery_va,
        boot_linux_va=boot_linux_va,
        bm_var=bm_var,
    )

    reusable = _build_reusable_inventory(report, role_map, gate_details, storage_loader_va)

    candidates = _rank_integration_candidates(
        report=report,
        addr_space=addr_space,
        disasm=disasm,
        gate_va=gate_va,
        menu_va=menu_va,
        gate_details=gate_details,
        boot_select_va=boot_select_va,
        app_init_va=app_init_va,
        init_timeline=init_timeline,
    )

    recon = BootFlowReconstruction(
        normal_boot_entry=app_init_va,
        boot_decision_function=boot_select_va,
        boot_menu_gate_function=gate_va,
        built_in_boot_menu_function=menu_va,
        kernel_storage_loader=storage_loader_va,
        recovery_loader=recovery_va,
        fastboot_entry=fastboot_va,
        kernel_handoff_function=boot_linux_va,
        boot_mode_var=bm_var,
        init_timeline=init_timeline,
        decision_branches=decision_branches,
        reusable_functions=reusable,
        integration_candidates=candidates,
    )

    ascii_diag, mermaid_diag = _render_diagrams(report, recon, role_map)
    recon.ascii_diagram = ascii_diag
    recon.mermaid_diagram = mermaid_diag

    if candidates:
        top = candidates[0]
        recon.summary = (
            f"Recommended Phase 2 integration strategy: {top.strategy} at 0x{top.integration_addr:08x} "
            f"(file offset 0x{top.file_offset:x}) inside {top.function_name} [{top.isa.value}, {top.confidence.value}]. "
            f"g_boot_mode={hex(bm_var.variable_address) if bm_var.variable_address else 'UNKNOWN'} "
            f"[{bm_var.confidence.value}] (FASTBOOT={bm_var.fastboot_value}, RECOVERY={bm_var.recovery_value})."
        )
    else:
        recon.summary = (
            "No verified integration candidate could be ranked automatically; manual disassembly review required."
        )

    return recon
