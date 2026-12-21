from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .arch import DisassemblerBackend
from .engine import AnalysisSession
from .models import InstructionSet
from .modern_menu import (
    MENU_AUTO_BOOT_SECONDS,
    build_modern_text_menu_payload,
    build_modern_vivid_split_payload,
    discover_modern_text_menu_primitives,
    find_modern_code_donors,
    find_preexisting_menu_hooks,
)
from .themes import DEFAULT_THEME


@dataclass
class IntegrationPlan:
    ready: bool
    strategy: Optional[str]
    integration_address: Optional[int]
    integration_file_offset: Optional[int]
    integration_isa: Optional[InstructionSet]
    branch_target_address: Optional[int]
    original_bytes_hex: Optional[str]
    original_instruction: Optional[str]
    replacement_bytes_hex: Optional[str]
    replacement_instruction: Optional[str]
    missing_dependencies: List[str] = field(default_factory=list)
    charging_warnings: List[str] = field(default_factory=list)
    safety_notes: List[str] = field(default_factory=list)
    extra_patches: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        def _hex(v: Optional[int]) -> Optional[str]:
            return f"0x{v:08x}" if v is not None else None

        return {
            "ready": self.ready,
            "strategy": self.strategy,
            "integration_address": _hex(self.integration_address),
            "integration_file_offset": (
                f"0x{self.integration_file_offset:x}" if self.integration_file_offset is not None else None
            ),
            "integration_isa": self.integration_isa.value if self.integration_isa else None,
            "branch_target_address": _hex(self.branch_target_address),
            "original_bytes": self.original_bytes_hex,
            "original_instruction": self.original_instruction,
            "replacement_bytes": self.replacement_bytes_hex,
            "replacement_instruction": self.replacement_instruction,
            "missing_dependencies": self.missing_dependencies,
            "charging_warnings": self.charging_warnings,
            "safety_notes": self.safety_notes,
            "extra_patches": self.extra_patches,
        }


def encode_unconditional_branch(
    src_addr: int,
    target_addr: int,
    isa: InstructionSet,
    width_bytes: int,
    disasm: DisassemblerBackend,
) -> Tuple[Optional[bytes], Optional[str], Optional[str]]:
    if isa == InstructionSet.THUMB:
        if (src_addr & 1) != 0 or (target_addr & 1) != 0:
            return None, None, "Thumb branch addresses must be 2-byte aligned."
        delta = target_addr - (src_addr + 4)
        if width_bytes == 2:
            if delta < -2048 or delta > 2046 or (delta & 1) != 0:
                return None, None, f"Thumb-16 branch range exceeded (delta={delta} bytes)."
            imm11 = (delta >> 1) & 0x7FF
            encoded = struct.pack("<H", 0xE000 | imm11)
        elif width_bytes == 4:
            if delta < -16777216 or delta > 16777214 or (delta & 1) != 0:
                return None, None, f"Thumb-2 B.W branch range exceeded (delta={delta} bytes)."
            s = (delta >> 24) & 1
            i1 = (delta >> 23) & 1
            i2 = (delta >> 22) & 1
            j1 = (~(i1 ^ s)) & 1
            j2 = (~(i2 ^ s)) & 1
            imm10 = (delta >> 12) & 0x3FF
            imm11 = (delta >> 1) & 0x7FF
            hw1 = 0xF000 | (s << 10) | imm10
            hw2 = 0x9000 | (j1 << 13) | (j2 << 11) | imm11
            encoded = struct.pack("<HH", hw1, hw2)
        else:
            return None, None, f"Unsupported Thumb instruction width: {width_bytes} bytes."
    elif isa == InstructionSet.ARM:
        if width_bytes != 4 or (src_addr & 3) != 0 or (target_addr & 3) != 0:
            return None, None, "ARM32 branch requires 4-byte alignment and 4-byte width."
        delta = target_addr - (src_addr + 8)
        if delta < -33554432 or delta > 33554428 or (delta & 3) != 0:
            return None, None, f"ARM32 branch range exceeded (delta={delta} bytes)."
        imm24 = (delta >> 2) & 0xFFFFFF
        encoded = struct.pack("<I", 0xEA000000 | imm24)
    elif isa == InstructionSet.AARCH64:
        if width_bytes != 4 or (src_addr & 3) != 0 or (target_addr & 3) != 0:
            return None, None, "AArch64 branch requires 4-byte alignment and 4-byte width."
        delta = target_addr - src_addr
        if delta < -134217728 or delta > 134217724 or (delta & 3) != 0:
            return None, None, f"AArch64 branch range exceeded (delta={delta} bytes)."
        imm26 = (delta >> 2) & 0x3FFFFFF
        encoded = struct.pack("<I", 0x14000000 | imm26)
    else:
        return None, None, f"Unsupported ISA for branch encoding: {isa.value}"

    insns = disasm.disasm_range(encoded, src_addr, isa, detail=False)
    if len(insns) != 1 or insns[0].size != width_bytes:
        return None, None, "Round-trip Capstone verification failed for encoded branch."
    ins = insns[0]
    expected_hex = f"#0x{target_addr:x}"
    if ins.mnemonic not in ("b", "b.w") or ins.op_str.lower() != expected_hex:
        return (
            None,
            None,
            f"Round-trip branch mismatch: decoded `{ins.mnemonic} {ins.op_str}`, expected target {expected_hex}.",
        )
    return encoded, f"{ins.mnemonic} {ins.op_str}", None


def encode_thumb_bl(
    src_addr: int,
    target_addr: int,
    disasm: DisassemblerBackend,
) -> Tuple[Optional[bytes], Optional[str], Optional[str]]:
    if (src_addr & 1) != 0 or (target_addr & 1) != 0:
        return None, None, "Thumb BL addresses must be 2-byte aligned."
    delta = target_addr - (src_addr + 4)
    if delta < -16777216 or delta > 16777214 or (delta & 1) != 0:
        return None, None, f"Thumb-2 BL range exceeded (delta={delta} bytes)."
    s = (delta >> 24) & 1
    i1 = (delta >> 23) & 1
    i2 = (delta >> 22) & 1
    j1 = (~(i1 ^ s)) & 1
    j2 = (~(i2 ^ s)) & 1
    imm10 = (delta >> 12) & 0x3FF
    imm11 = (delta >> 1) & 0x7FF
    hw1 = 0xF000 | (s << 10) | imm10
    hw2 = 0xD000 | (j1 << 13) | (j2 << 11) | imm11
    encoded = struct.pack("<HH", hw1, hw2)
    insns = disasm.disasm_range(encoded, src_addr, InstructionSet.THUMB, detail=False)
    if len(insns) != 1 or insns[0].size != 4:
        return None, None, "Round-trip Capstone verification failed for encoded BL."
    ins = insns[0]
    expected_hex = f"#0x{target_addr:x}"
    if ins.mnemonic != "bl" or ins.op_str.lower() != expected_hex:
        return (
            None,
            None,
            f"Round-trip BL mismatch: decoded `{ins.mnemonic} {ins.op_str}`, expected target {expected_hex}.",
        )
    return encoded, f"{ins.mnemonic} {ins.op_str}", None


def _plan_modern_text_boot_menu(
    session: AnalysisSession,
    cand: Any,
    charging_warnings: List[str],
    patch_mode: str = "minimal",
    ui_theme: str = DEFAULT_THEME,
) -> IntegrationPlan:
    report = session.report
    missing: List[str] = []
    safety_notes: List[str] = []
    prim = discover_modern_text_menu_primitives(report, session.addr_space, session.disassembler)
    if not prim.supported or prim.hook is None:
        missing.extend(prim.errors or ["Modern text boot menu prerequisites were not verified."])
        return IntegrationPlan(
            ready=False,
            strategy="MODERN_TEXT_BOOT_MENU",
            integration_address=cand.integration_addr,
            integration_file_offset=cand.file_offset,
            integration_isa=cand.isa,
            branch_target_address=None,
            original_bytes_hex=cand.original_bytes_hex,
            original_instruction=cand.original_instruction,
            replacement_bytes_hex=None,
            replacement_instruction=None,
            missing_dependencies=missing,
            charging_warnings=charging_warnings,
        )

    hook = prim.hook
    hook_orig = bytes.fromhex(cand.original_bytes_hex)
    actual_hook = session.addr_space.read_bytes(hook.site_addr, len(hook_orig))
    if actual_hook != hook_orig or actual_hook != hook.original_bytes:
        missing.append(f"Modern boot mode hook bytes mismatch at 0x{hook.site_addr:08x}.")
        return IntegrationPlan(
            ready=False,
            strategy="MODERN_TEXT_BOOT_MENU",
            integration_address=hook.site_addr,
            integration_file_offset=session.addr_space.va_to_file_offset(hook.site_addr),
            integration_isa=InstructionSet.THUMB,
            branch_target_address=None,
            original_bytes_hex=hook_orig.hex(),
            original_instruction=hook.original_instruction,
            replacement_bytes_hex=None,
            replacement_instruction=None,
            missing_dependencies=missing,
            charging_warnings=charging_warnings,
        )

    donors = find_modern_code_donors(report, session.addr_space, session.disassembler, min_size=256)
    chosen_cave = None
    chosen_blobs: List[Tuple[CodeCave, bytes]] = []
    effective_mode = patch_mode
    split_used = False
    vivid_requested = str(patch_mode).lower() == "vivid-ui"

    def _donor_ranges_overlap(a: CodeCave, b: CodeCave) -> bool:
        return a.address < b.address + b.size and b.address < a.address + a.size

    for try_mode in ([patch_mode, "minimal"] if vivid_requested else [patch_mode]):
        for cave in donors:
            entry_va = cave.address + cave.entry_offset
            try:
                candidate_payload = build_modern_text_menu_payload(
                    prim,
                    entry_va,
                    patch_mode=try_mode,
                    theme_name=ui_theme,
                )
            except Exception:
                continue
            full_blob = cave.prefix_bytes + candidate_payload
            if len(full_blob) <= cave.size:
                chosen_cave = cave
                chosen_blobs = [(cave, full_blob)]
                effective_mode = try_mode
                break
        if chosen_cave is not None:
            break
        if try_mode == patch_mode and vivid_requested and prim.vivid_ui_ready:
            for code_cave in donors:
                code_va = code_cave.address + code_cave.entry_offset
                for data_cave in donors:
                    if data_cave is code_cave or _donor_ranges_overlap(code_cave, data_cave):
                        continue
                    data_va = data_cave.address + data_cave.entry_offset
                    if data_va % 4 != 0:
                        continue
                    try:
                        code_part, data_part = build_modern_vivid_split_payload(
                            prim,
                            code_va,
                            data_va,
                            theme_name=ui_theme,
                        )
                    except Exception:
                        continue
                    code_blob = code_cave.prefix_bytes + code_part
                    data_blob = data_cave.prefix_bytes + data_part
                    if len(code_blob) <= code_cave.size and len(data_blob) <= data_cave.size:
                        chosen_cave = code_cave
                        chosen_blobs = [(code_cave, code_blob), (data_cave, data_blob)]
                        effective_mode = try_mode
                        split_used = True
                        break
                if chosen_cave is not None:
                    break
            if chosen_cave is not None:
                break
    if effective_mode != patch_mode:
        fallback_len = len(chosen_blobs[0][1]) if chosen_blobs else 0
        safety_notes.append(
            f"Requested vivid-ui payload exceeded available donor region size; fell back to dual-button watchdog-safe minimal mode ({fallback_len} B)."
        )
    if chosen_cave is None:
        missing.append("No verified executable code donor region large enough for the injected boot menu payload.")
        return IntegrationPlan(
            ready=False,
            strategy="MODERN_TEXT_BOOT_MENU",
            integration_address=hook.site_addr,
            integration_file_offset=session.addr_space.va_to_file_offset(hook.site_addr),
            integration_isa=InstructionSet.THUMB,
            branch_target_address=None,
            original_bytes_hex=hook_orig.hex(),
            original_instruction=hook.original_instruction,
            replacement_bytes_hex=None,
            replacement_instruction=None,
            missing_dependencies=missing,
            charging_warnings=charging_warnings,
        )

    cave_entry_va = chosen_cave.address + chosen_cave.entry_offset
    repl_bytes, repl_ins, enc_err = encode_thumb_bl(
        src_addr=hook.site_addr,
        target_addr=cave_entry_va,
        disasm=session.disassembler,
    )
    if enc_err or repl_bytes is None:
        missing.append(f"BL encoding failed: {enc_err}")
        return IntegrationPlan(
            ready=False,
            strategy="MODERN_TEXT_BOOT_MENU",
            integration_address=hook.site_addr,
            integration_file_offset=session.addr_space.va_to_file_offset(hook.site_addr),
            integration_isa=InstructionSet.THUMB,
            branch_target_address=cave_entry_va,
            original_bytes_hex=hook_orig.hex(),
            original_instruction=hook.original_instruction,
            replacement_bytes_hex=None,
            replacement_instruction=None,
            missing_dependencies=missing,
            charging_warnings=charging_warnings,
        )

    extra_patches: List[Dict[str, Any]] = []
    for idx, (cave, blob) in enumerate(chosen_blobs):
        cave_orig = session.addr_space.read_bytes(cave.address, len(blob))
        if cave_orig is None:
            missing.append(f"Code cave 0x{cave.address:08x} is not file-backed.")
            return IntegrationPlan(
                ready=False,
                strategy="MODERN_TEXT_BOOT_MENU",
                integration_address=hook.site_addr,
                integration_file_offset=session.addr_space.va_to_file_offset(hook.site_addr),
                integration_isa=InstructionSet.THUMB,
                branch_target_address=cave_entry_va,
                original_bytes_hex=hook_orig.hex(),
                original_instruction=hook.original_instruction,
                replacement_bytes_hex=None,
                replacement_instruction=None,
                missing_dependencies=missing,
                charging_warnings=charging_warnings,
            )
        extra_patches.append(
            {
                "name": "modern_text_boot_menu_payload" if idx == 0 else "modern_text_boot_menu_payload_data",
                "address": cave.address,
                "file_offset": cave.file_offset,
                "size": len(blob),
                "isa": InstructionSet.THUMB.value,
                "original_sha256": hashlib.sha256(cave_orig).hexdigest(),
                "replacement_bytes_hex": blob.hex(),
                "replacement_sha256": hashlib.sha256(blob).hexdigest(),
                "region": cave.region_name,
            }
        )
    payload = chosen_blobs[0][1]
    hook_ranges = [(hook.site_addr, hook.site_addr + len(hook_orig))]
    hook_ranges.extend((cave.address, cave.address + len(blob)) for cave, blob in chosen_blobs)
    legacy_hook_targets = find_preexisting_menu_hooks(report, session.addr_space, session.disassembler, prim)
    for tgt in legacy_hook_targets:
        if any(lo <= tgt < hi for lo, hi in hook_ranges):
            continue
        orig_legacy = session.addr_space.read_bytes(tgt, 4)
        legacy_fo = session.addr_space.va_to_file_offset(tgt)
        if orig_legacy is None or len(orig_legacy) != 4 or legacy_fo is None:
            continue
        legacy_stub = b"\x00\x20\x70\x47"
        if orig_legacy == legacy_stub:
            continue
        extra_patches.append(
            {
                "name": "legacy_boot_menu_stub" if len(extra_patches) == 2 else f"legacy_boot_menu_stub_{len(extra_patches) - 1}",
                "address": tgt,
                "file_offset": legacy_fo,
                "size": 4,
                "isa": InstructionSet.THUMB.value,
                "original_sha256": hashlib.sha256(orig_legacy).hexdigest(),
                "replacement_bytes_hex": legacy_stub.hex(),
                "replacement_sha256": hashlib.sha256(legacy_stub).hexdigest(),
                "region": "pre-existing legacy boot menu hook",
            }
        )
        hook_ranges.append((tgt, tgt + 4))
        safety_notes.append(
            f"Detected a pre-existing boot menu hook at 0x{tgt:08x} (called from boot_mode_select before "
            f"app_mt_boot_init) and replaced its first 4 bytes with a return-0 stub so the Sunset Arcade menu is "
            f"reached instead of the old text menu."
        )

    safety_notes.append(
        f"Hook site 0x{hook.site_addr:08x} is in the boot application initializer and replaces the two-instruction "
        f"g_boot_mode load sequence ({hook.original_instruction}) with the same-size branch {hook_orig.hex()} -> "
        f"{repl_bytes.hex()} ({repl_ins})."
    )
    safety_notes.append(
        f"The injected menu first reads g_boot_mode at 0x{prim.g_boot_mode_addr:08x}; when it is non-zero (recovery, "
        f"fastboot, meta, factory, charging, etc.) the menu is skipped and the original value remains in r3 for the "
        f"stock comparison/branch. On normal boot it displays the Sunset Arcade menu (Recovery / Fastboot / Normal "
        f"Boot), starts a {MENU_AUTO_BOOT_SECONDS}-second countdown, and writes the selected existing mode value to "
        f"g_boot_mode. If no key is pressed, Normal Boot is selected automatically when the countdown expires; "
        f"pressing Volume Up, Volume Down, or Power cancels the countdown for manual choice."
    )
    donor_impact = (
        "The donor region contains legacy unlock/lock UI helper routines, so those fastboot confirmation commands "
        "are not available in this patched build; core fastboot commands remain intact."
        if "legacy" in chosen_cave.region_name.lower()
        else (
            f"The donor region is a diagnostic UART register dump helper guarded with a 4-byte return-0 stub at "
            f"0x{chosen_cave.address:08x}; menu entry starts safely at 0x{cave_entry_va:08x}."
            if chosen_cave.entry_offset > 0
            else "The donor function has no callers, branch references, or pointers anywhere in this image."
        )
    )
    safety_notes.append(
        f"Payload is stored in {len(payload)} bytes inside executable code donor region 0x{chosen_cave.address:08x} "
        f"({chosen_cave.region_name}, {chosen_cave.size} bytes), outside the boot/normal-fastboot path and not inside "
        f"a referenced data table. {donor_impact}"
    )
    if split_used and len(chosen_blobs) > 1:
        data_cave, data_blob = chosen_blobs[1]
        safety_notes.append(
            f"The vivid UI payload is split across two verified donor regions because no single cave was large enough: "
            f"executable code at 0x{chosen_cave.address:08x} ({len(payload)} B) and read-only UI tables/strings at "
            f"0x{data_cave.address:08x} ({len(data_blob)} B, {data_cave.region_name}). The code references the data "
            f"region directly through absolute addresses, so no extra relocation or writable memory is required."
        )
    safety_notes.append(
        f"The menu loop calls the discovered watchdog restart routine 0x{prim.wdt_restart_addr:08x} on every poll and "
        f"key-hold wait iteration so the hardware watchdog cannot reset the device while the menu is displayed."
    )

    return IntegrationPlan(
        ready=(len(missing) == 0),
        strategy="MODERN_TEXT_BOOT_MENU",
        integration_address=hook.site_addr,
        integration_file_offset=session.addr_space.va_to_file_offset(hook.site_addr),
        integration_isa=InstructionSet.THUMB,
        branch_target_address=cave_entry_va,
        original_bytes_hex=hook_orig.hex(),
        original_instruction=hook.original_instruction,
        replacement_bytes_hex=repl_bytes.hex(),
        replacement_instruction=repl_ins,
        missing_dependencies=missing,
        charging_warnings=charging_warnings,
        safety_notes=safety_notes,
        extra_patches=extra_patches,
    )


def plan_boot_menu_integration(
    session: AnalysisSession,
    patch_mode: str = "minimal",
    ui_theme: str = DEFAULT_THEME,
) -> IntegrationPlan:
    report = session.report
    recon = report.boot_flow_reconstruction
    missing: List[str] = []
    chg_warnings: List[str] = []
    safety_notes: List[str] = []

    if recon is None:
        return IntegrationPlan(
            ready=False,
            strategy=None,
            integration_address=None,
            integration_file_offset=None,
            integration_isa=None,
            branch_target_address=None,
            original_bytes_hex=None,
            original_instruction=None,
            replacement_bytes_hex=None,
            replacement_instruction=None,
            missing_dependencies=["Phase 2 boot-flow reconstruction has not been completed."],
        )

    di = report.display_input_assessment
    chg = report.charging_assessment
    hw_chg = chg.get("hardware_charging", {})
    ui_chg = chg.get("visual_charging_ui_only", {})

    if not di.get("display_init_found"):
        missing.append("Display initialization driver (mt_disp_init) not verified.")
    if not di.get("key_detect_found") and not any(
        rf.capability == "hardware_key_poll" and rf.reusable for rf in recon.reusable_functions
    ):
        missing.append("Hardware key input routine (mtk_detect_key / keypad) not verified.")

    if not hw_chg.get("pmic_init_found"):
        chg_warnings.append("PMIC hardware initialization not verified; charging safety requires manual confirmation.")
    if not hw_chg.get("charger_hw_control_found"):
        chg_warnings.append("Hardware charger current/CV control routine not confirmed.")
    if ui_chg.get("charging_display_ui_found") and not hw_chg.get("charger_hw_control_found"):
        chg_warnings.append("Only charging UI/logo was found; displaying a charging icon does not enable battery charging.")

    gate_cand = next(
        (c for c in recon.integration_candidates if c.strategy == "BUILT_IN_MENU_KEY_GATE"),
        None,
    )
    modern_cand = next(
        (c for c in recon.integration_candidates if c.strategy == "MODERN_TEXT_BOOT_MENU"),
        None,
    )

    if gate_cand is None and modern_cand is not None:
        return _plan_modern_text_boot_menu(
            session,
            modern_cand,
            list(chg_warnings),
            patch_mode=patch_mode,
            ui_theme=ui_theme,
        )

    if gate_cand is None:
        missing.append(
            "No built-in boot menu key-gate candidate found for automatic minimal patching; "
            "configure verified CONFIG_PATCH_INTEGRATION_ADDR, CONFIG_PATCH_ORIGINAL_BYTES, "
            "and CONFIG_PATCH_REPLACEMENT_BYTES manually in lk.config."
        )
        fallback = recon.integration_candidates[0] if recon.integration_candidates else None
        return IntegrationPlan(
            ready=False,
            strategy=fallback.strategy if fallback else None,
            integration_address=fallback.integration_addr if fallback else None,
            integration_file_offset=fallback.file_offset if fallback else None,
            integration_isa=fallback.isa if fallback else None,
            branch_target_address=None,
            original_bytes_hex=fallback.original_bytes_hex if fallback else None,
            original_instruction=fallback.original_instruction if fallback else None,
            replacement_bytes_hex=None,
            replacement_instruction=None,
            missing_dependencies=missing,
            charging_warnings=chg_warnings,
        )

    target_addr = gate_cand.suggested_target_addr
    if target_addr is None:
        missing.append("Built-in boot menu entry block address could not be verified.")
        return IntegrationPlan(
            ready=False,
            strategy=gate_cand.strategy,
            integration_address=gate_cand.integration_addr,
            integration_file_offset=gate_cand.file_offset,
            integration_isa=gate_cand.isa,
            branch_target_address=None,
            original_bytes_hex=gate_cand.original_bytes_hex,
            original_instruction=gate_cand.original_instruction,
            replacement_bytes_hex=None,
            replacement_instruction=None,
            missing_dependencies=missing,
            charging_warnings=chg_warnings,
        )

    orig_bytes = bytes.fromhex(gate_cand.original_bytes_hex)
    repl_bytes, repl_ins, enc_err = encode_unconditional_branch(
        src_addr=gate_cand.integration_addr,
        target_addr=target_addr,
        isa=gate_cand.isa,
        width_bytes=len(orig_bytes),
        disasm=session.disassembler,
    )
    if enc_err or repl_bytes is None:
        missing.append(f"Branch encoding failed: {enc_err}")
        return IntegrationPlan(
            ready=False,
            strategy=gate_cand.strategy,
            integration_address=gate_cand.integration_addr,
            integration_file_offset=gate_cand.file_offset,
            integration_isa=gate_cand.isa,
            branch_target_address=target_addr,
            original_bytes_hex=gate_cand.original_bytes_hex,
            original_instruction=gate_cand.original_instruction,
            replacement_bytes_hex=None,
            replacement_instruction=None,
            missing_dependencies=missing,
            charging_warnings=chg_warnings,
        )

    if any("battery" in s.lower() for s in gate_cand.post_initialized_subsystems):
        chg_warnings.append(
            "battery_init executes AFTER boot_mode_select in this LK build: PMIC is already initialized "
            "during platform_early_init (no double-init), but power-off charging (KPOC) boot will display "
            "the boot menu before battery_init runs. Verify KPOC behavior during hardware testing."
        )

    safety_notes.append(
        f"Reuses LK built-in 3-option boot menu (Recovery / Fastboot / Normal) at 0x{recon.built_in_boot_menu_function:08x} "
        f"with existing watchdog disable/re-enable wrappers and existing display/keypad/PMIC initialization."
    )
    safety_notes.append(
        "Preserves META mode, RTC Fastboot (adb reboot bootloader), factory checks, and misc boot-recovery BCB."
    )
    safety_notes.append(
        f"Same-size in-place instruction replacement ({len(orig_bytes)} bytes -> {len(repl_bytes)} bytes): "
        "zero code cave, zero relocation, zero binary size change."
    )

    return IntegrationPlan(
        ready=(len(missing) == 0),
        strategy=gate_cand.strategy,
        integration_address=gate_cand.integration_addr,
        integration_file_offset=gate_cand.file_offset,
        integration_isa=gate_cand.isa,
        branch_target_address=target_addr,
        original_bytes_hex=gate_cand.original_bytes_hex,
        original_instruction=gate_cand.original_instruction,
        replacement_bytes_hex=repl_bytes.hex(),
        replacement_instruction=repl_ins,
        missing_dependencies=missing,
        charging_warnings=chg_warnings,
        safety_notes=safety_notes,
    )
