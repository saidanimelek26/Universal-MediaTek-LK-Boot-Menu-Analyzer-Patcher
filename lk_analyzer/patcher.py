from __future__ import annotations

import hashlib
import shutil
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from .boot_warning import config_bool, resolve_orange_warning_patch
from .cert_bypass import try_apply_cert_bypass
from .config_manager import (
    ConfigValidationResult,
    parse_hex_or_int,
    validate_kconfig_against_binary,
)
from .engine import AnalysisSession
from .models import InstructionSet


@dataclass
class PatchExecutionResult:
    success: bool
    dry_run: bool
    original_path: str
    output_path: Optional[str]
    backup_path: Optional[str]
    original_sha256: str
    original_md5: str
    patched_sha256: Optional[str]
    patched_md5: Optional[str]
    original_size: int
    patched_size: Optional[int]
    integration_address: Optional[int]
    file_offset: Optional[int]
    isa: Optional[InstructionSet]
    original_bytes_hex: Optional[str]
    replacement_bytes_hex: Optional[str]
    changed_byte_count: int
    before_disassembly: List[Dict[str, str]] = field(default_factory=list)
    after_disassembly: List[Dict[str, str]] = field(default_factory=list)
    extra_regions: List[Dict[str, Any]] = field(default_factory=list)
    validation: Optional[ConfigValidationResult] = None
    post_checks: List[Dict[str, Any]] = field(default_factory=list)
    verification_stages: Dict[str, Any] = field(default_factory=dict)
    cert_bypass: Optional[Dict[str, Any]] = None
    boot_warning: Optional[Dict[str, Any]] = None
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    timestamp_utc: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "success": self.success,
            "dry_run": self.dry_run,
            "timestamp_utc": self.timestamp_utc,
            "original_path": self.original_path,
            "output_path": self.output_path,
            "backup_path": self.backup_path,
            "hashes": {
                "original_sha256": self.original_sha256,
                "original_md5": self.original_md5,
                "patched_sha256": self.patched_sha256,
                "patched_md5": self.patched_md5,
            },
            "sizes": {
                "original_size": self.original_size,
                "patched_size": self.patched_size,
            },
            "patch_site": {
                "integration_address": (
                    f"0x{self.integration_address:08x}" if self.integration_address is not None else None
                ),
                "file_offset": f"0x{self.file_offset:x}" if self.file_offset is not None else None,
                "isa": self.isa.value if self.isa else None,
                "original_bytes": self.original_bytes_hex,
                "replacement_bytes": self.replacement_bytes_hex,
                "changed_byte_count": self.changed_byte_count,
            },
            "before_disassembly": self.before_disassembly,
            "after_disassembly": self.after_disassembly,
            "extra_regions": self.extra_regions,
            "validation": self.validation.to_dict() if self.validation else None,
            "post_checks": self.post_checks,
            "verification_stages": self.verification_stages,
            "cert_bypass": self.cert_bypass,
            "boot_warning": self.boot_warning,
            "errors": self.errors,
            "warnings": self.warnings,
        }


def _disasm_context_bytes(
    raw_file: bytes,
    payload_offset: int,
    base_va: int,
    func_va: int,
    func_end: int,
    site_va: int,
    isa: InstructionSet,
    session: AnalysisSession,
    radius: int = 5,
) -> List[Dict[str, str]]:
    start_poff = func_va - base_va
    span = max(min(func_end - func_va, 0x2000), 16)
    file_start = payload_offset + start_poff
    chunk = raw_file[file_start : file_start + span]
    insns = session.disassembler.disasm_range(chunk, func_va, isa, detail=False, count=400)
    rows = [
        {
            "address": f"0x{ins.address:08x}",
            "addr_int": ins.address,
            "bytes": ins.bytes.hex(),
            "mnemonic": ins.mnemonic,
            "operands": ins.op_str,
        }
        for ins in insns
        if ins.address < func_end
    ]
    idx = -1
    for i, r in enumerate(rows):
        if r["addr_int"] == site_va:
            idx = i
            break
    if idx < 0:
        return [
            {"address": r["address"], "bytes": r["bytes"], "mnemonic": r["mnemonic"], "operands": r["operands"]}
            for r in rows[: radius * 2 + 1]
        ]
    lo = max(0, idx - radius)
    hi = min(len(rows), idx + radius + 1)
    return [
        {"address": r["address"], "bytes": r["bytes"], "mnemonic": r["mnemonic"], "operands": r["operands"]}
        for r in rows[lo:hi]
    ]


def apply_safe_patch(
    session: AnalysisSession,
    config: Dict[str, Any],
    output_path: Optional[str] = None,
    backup_dir: Optional[str] = None,
    dry_run: bool = False,
    cert_bypass_mode: str = "auto",
    disable_orange_warning: Optional[bool] = None,
) -> PatchExecutionResult:
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    orig_path = Path(session.report.container.file_path).resolve()
    orig_raw = orig_path.read_bytes()
    orig_sha = hashlib.sha256(orig_raw).hexdigest()
    orig_md5 = hashlib.md5(orig_raw).hexdigest()

    val = validate_kconfig_against_binary(config, session, allow_hash_mismatch=False)
    res = PatchExecutionResult(
        success=False,
        dry_run=dry_run,
        original_path=str(orig_path),
        output_path=str(Path(output_path).resolve()) if output_path else None,
        backup_path=None,
        original_sha256=orig_sha,
        original_md5=orig_md5,
        patched_sha256=None,
        patched_md5=None,
        original_size=len(orig_raw),
        patched_size=None,
        integration_address=parse_hex_or_int(config.get("CONFIG_PATCH_INTEGRATION_ADDR")),
        file_offset=val.patch_file_offset,
        isa=val.patch_isa,
        original_bytes_hex=config.get("CONFIG_PATCH_ORIGINAL_BYTES"),
        replacement_bytes_hex=config.get("CONFIG_PATCH_REPLACEMENT_BYTES"),
        changed_byte_count=0,
        validation=val,
        warnings=list(val.warnings),
        timestamp_utc=ts,
        verification_stages={
            "1_analysis_completed": True,
            "2_patch_generated": False,
            "3_patch_statically_validated": False,
            "4_emulator_tested": False,
            "5_physical_hardware_boot_tested": False,
        },
    )

    if orig_sha != session.report.container.sha256:
        res.errors.append("Input binary changed on disk since analysis started; aborting patch.")
        return res

    if not val.valid:
        res.errors.extend(val.errors)
        return res

    patch_ready = config.get("CONFIG_PATCH_READY")
    if patch_ready is False or (
        isinstance(patch_ready, str) and patch_ready.strip().lower() in ("n", "false", "0", "no")
    ):
        res.errors.append("No verified automatic patch integration plan is available for this image.")
        return res

    int_va = res.integration_address
    foff = val.patch_file_offset
    isa = val.patch_isa
    assert int_va is not None and foff is not None and isa is not None

    orig_bytes = bytes.fromhex(str(res.original_bytes_hex).replace(" ", ""))
    repl_bytes = bytes.fromhex(str(res.replacement_bytes_hex).replace(" ", ""))

    if foff < 0 or foff + len(orig_bytes) > len(orig_raw):
        res.errors.append(f"Patch file offset 0x{foff:x} (+{len(orig_bytes)} bytes) exceeds file size.")
        return res

    if orig_raw[foff : foff + len(orig_bytes)] != orig_bytes:
        res.errors.append(
            f"Raw file bytes at offset 0x{foff:x} do not match expected original_bytes ({orig_bytes.hex()})."
        )
        return res

    containing_fn = None
    for fn in session.report.functions.values():
        if fn.address <= int_va < fn.end_address:
            containing_fn = fn
            break
    if containing_fn is None:
        res.errors.append(f"Refusing to patch outside discovered function bounds (0x{int_va:08x}).")
        return res

    patched_buf = bytearray(orig_raw)
    patched_buf[foff : foff + len(repl_bytes)] = repl_bytes
    allowed_ranges = [(foff, foff + len(repl_bytes))]

    for extra_index, extra_prefix in enumerate(
        (
            "CONFIG_PATCH_EXTRA_",
            "CONFIG_PATCH_EXTRA2_",
            "CONFIG_PATCH_EXTRA3_",
            "CONFIG_PATCH_EXTRA4_",
        )
    ):
        extra_name = (
            "modern_text_boot_menu_payload"
            if extra_index == 0
            else "modern_text_boot_menu_payload_data"
            if extra_index == 1
            else f"additional_patch_{extra_index}"
        )
        extra_addr = parse_hex_or_int(config.get(extra_prefix + "ADDR"))
        if extra_addr is None:
            continue
        extra_size = parse_hex_or_int(config.get(extra_prefix + "SIZE"))
        extra_repl_hex = config.get(extra_prefix + "REPLACEMENT_BYTES")
        extra_fo = session.addr_space.va_to_file_offset(extra_addr)
        if extra_size is None or extra_fo is None or not isinstance(extra_repl_hex, str) or not extra_repl_hex:
            res.errors.append("Extra patch region config is incomplete.")
            return res
        try:
            extra_repl = bytes.fromhex(extra_repl_hex.replace(" ", ""))
        except ValueError as exc:
            res.errors.append(f"Invalid extra patch replacement hex: {exc}")
            return res
        if len(extra_repl) != extra_size or extra_fo + extra_size > len(orig_raw):
            res.errors.append("Extra patch region size does not fit the target file.")
            return res
        orig_extra_bytes = orig_raw[extra_fo : extra_fo + extra_size]
        expected_extra_hash = config.get(extra_prefix + "ORIGINAL_SHA256")
        if (
            isinstance(expected_extra_hash, str)
            and expected_extra_hash
            and hashlib.sha256(orig_extra_bytes).hexdigest().lower() != expected_extra_hash.lower()
        ):
            res.errors.append(
                f"Raw file bytes at extra region offset 0x{extra_fo:x} do not match expected original SHA-256."
            )
            return res
        overlap = any(lo < extra_fo + extra_size and extra_fo < hi for lo, hi in allowed_ranges)
        if overlap:
            res.errors.append("Extra patch region overlaps another patched region.")
            return res
        patched_buf[extra_fo : extra_fo + extra_size] = extra_repl
        allowed_ranges.append((extra_fo, extra_fo + extra_size))
        res.extra_regions.append(
            {
                "name": extra_name,
                "address": f"0x{extra_addr:08x}",
                "file_offset": f"0x{extra_fo:x}",
                "size": extra_size,
                "original_sha256": hashlib.sha256(orig_extra_bytes).hexdigest(),
                "replacement_sha256": hashlib.sha256(extra_repl).hexdigest(),
            }
        )

    warning_enabled = (
        config_bool(config.get("CONFIG_PATCH_DISABLE_ORANGE_WARNING", False))
        if disable_orange_warning is None
        else bool(disable_orange_warning)
    )
    warning_patch = None
    if warning_enabled:
        warning_patch, warning_error = resolve_orange_warning_patch(session, config)
        if warning_patch is None:
            res.errors.append(
                f"Orange state warning suppression requested but could not be applied: {warning_error}"
            )
            return res
        wfoff = warning_patch.file_offset
        if orig_raw[wfoff : wfoff + warning_patch.size] != warning_patch.original_bytes:
            res.errors.append("Raw file bytes do not match the verified orange state warning function entry.")
            return res
        overlap = any(lo < wfoff + warning_patch.size and wfoff < hi for lo, hi in allowed_ranges)
        if overlap:
            res.errors.append("Orange state warning patch overlaps another patched region.")
            return res
        patched_buf[wfoff : wfoff + warning_patch.size] = warning_patch.replacement_bytes
        allowed_ranges.append((wfoff, wfoff + warning_patch.size))
        res.boot_warning = warning_patch.to_dict()
        res.extra_regions.append(
            {
                "name": "orange_state_warning_disable",
                "address": f"0x{warning_patch.address:08x}",
                "file_offset": f"0x{wfoff:x}",
                "size": warning_patch.size,
                "original_sha256": hashlib.sha256(warning_patch.original_bytes).hexdigest(),
                "replacement_sha256": hashlib.sha256(warning_patch.replacement_bytes).hexdigest(),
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

    pre_diffs = [i for i in range(len(orig_raw)) if orig_raw[i] != pre_bypass_bytes[i]]
    out_of_range_diffs = [
        i for i in pre_diffs if not any(lo <= i < hi for lo, hi in allowed_ranges)
    ]
    res.changed_byte_count = len(pre_diffs)
    res.patched_size = len(patched_bytes)
    res.patched_sha256 = hashlib.sha256(patched_bytes).hexdigest()
    res.patched_md5 = hashlib.md5(patched_bytes).hexdigest()

    base_va = session.addr_space.base_address
    poff_base = session.report.container.payload_offset
    res.before_disassembly = _disasm_context_bytes(
        orig_raw, poff_base, base_va, containing_fn.address, containing_fn.end_address, int_va, isa, session
    )
    res.after_disassembly = _disasm_context_bytes(
        pre_bypass_bytes, poff_base, base_va, containing_fn.address, containing_fn.end_address, int_va, isa, session
    )

    after_site_row = next((r for r in res.after_disassembly if int(r["address"], 16) == int_va), None)
    size_detail = f"pre-bypass original={len(orig_raw)} bytes, patched={len(pre_bypass_bytes)} bytes"
    if cb_res.applied:
        size_detail += (
            f"; final image with cert2 bypass={len(patched_bytes)} bytes ({len(patched_bytes) - len(orig_raw):+,} B "
            f"from cert2 {cb_res.effective_mode} bypass)"
        )
        if cb_res.trailing_zero_padding_trimmed:
            size_detail += (
                f"; {cb_res.trailing_zero_padding_trimmed:,} B of bypass growth absorbed by trimming trailing zero padding"
            )
    post_checks = [
        {
            "check": "binary_size_preserved",
            "passed": len(pre_bypass_bytes) == len(orig_raw),
            "detail": size_detail,
        },
        {
            "check": "only_target_range_modified",
            "passed": len(out_of_range_diffs) == 0 and len(pre_diffs) > 0,
            "detail": (
                f"changed_bytes={len(pre_diffs)} inside "
                + ", ".join(f"[0x{lo:x}, 0x{hi:x})" for lo, hi in allowed_ranges)
            ),
        },
        {
            "check": "post_patch_instruction_boundary_valid",
            "passed": after_site_row is not None and after_site_row["bytes"] == repl_bytes.hex(),
            "detail": (
                f"decoded `{after_site_row['mnemonic']} {after_site_row['operands']}`"
                if after_site_row
                else "failed to decode replacement at integration site"
            ),
        },
        {
            "check": "neighboring_instructions_intact",
            "passed": _check_neighbors_intact(res.before_disassembly, res.after_disassembly, int_va, len(orig_bytes)),
            "detail": "Verified instructions before and after patch site remained aligned and unmodified",
        },
    ]
    if res.extra_regions:
        extra_ok = all(
            hashlib.sha256(pre_bypass_bytes[int(er["file_offset"], 16) : int(er["file_offset"], 16) + int(er["size"])]).hexdigest()
            == er["replacement_sha256"]
            for er in res.extra_regions
        )
        post_checks.append(
            {
                "check": "extra_cave_payload_written",
                "passed": extra_ok,
                "detail": ", ".join(
                    f"{er['name']} @ {er['address']} ({er['size']} B)" for er in res.extra_regions
                ),
            }
        )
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
        post_checks.append(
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
        post_checks.append(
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
        post_checks.append(
            {
                "check": "cert2_secure_boot_bypass_disabled",
                "passed": True,
                "detail": "disabled by configuration; stale cert2 digests were intentionally left untouched",
            }
        )
    else:
        post_checks.append(
            {
                "check": "cert2_secure_boot_bypass_not_required",
                "passed": True,
                "detail": f"status={cb_res.status}: " + (cb_res.notes[0] if cb_res.notes else "no cert2 bypass needed"),
            }
        )
    res.post_checks = post_checks

    if not all(c["passed"] for c in post_checks):
        for c in post_checks:
            if not c["passed"]:
                res.errors.append(f"Post-patch check failed ({c['check']}): {c['detail']}")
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
        res.errors.append("Refusing to overwrite original LK binary in-place; specify a separate output file path.")
        return res

    bdir = Path(backup_dir).resolve() if backup_dir else (out_file.parent / "backups")
    bdir.mkdir(parents=True, exist_ok=True)
    bak_file = bdir / f"{orig_path.stem}_{orig_sha[:8]}.orig.bak"
    if not bak_file.exists():
        shutil.copy2(orig_path, bak_file)
    bak_sha = hashlib.sha256(bak_file.read_bytes()).hexdigest()
    if bak_sha != orig_sha:
        res.errors.append(f"Backup verification failed: {bak_file} SHA-256 mismatch.")
        return res
    res.backup_path = str(bak_file)

    out_file.parent.mkdir(parents=True, exist_ok=True)
    out_file.write_bytes(patched_bytes)

    disk_patched = out_file.read_bytes()
    disk_orig = orig_path.read_bytes()
    if hashlib.sha256(disk_orig).hexdigest() != orig_sha:
        res.errors.append("Original binary integrity check failed after write!")
        return res
    if hashlib.sha256(disk_patched).hexdigest() != res.patched_sha256:
        res.errors.append("Written patched binary read-back hash mismatch!")
        return res

    res.verification_stages["2_patch_generated"] = True
    res.success = True
    return res


def _check_neighbors_intact(
    before: List[Dict[str, str]],
    after: List[Dict[str, str]],
    site_va: int,
    site_size: int,
) -> bool:
    site_end = site_va + max(site_size, 1)
    b_map = {
        int(r["address"], 16): r["bytes"]
        for r in before
        if not (site_va <= int(r["address"], 16) < site_end)
    }
    a_map = {
        int(r["address"], 16): r["bytes"]
        for r in after
        if not (site_va <= int(r["address"], 16) < site_end)
    }
    common = set(b_map) & set(a_map)
    return (
        len(common) > 0
        and all(b_map[addr] == a_map[addr] for addr in common)
        and not (set(b_map) - set(a_map))
    )


def export_patch_report_md(result: PatchExecutionResult, output_path: str) -> str:
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)

    mode_str = "DRY-RUN PREVIEW (NO BINARY WRITTEN)" if result.dry_run else "PATCH GENERATED & STATICALLY VALIDATED"
    st = result.verification_stages

    lines = [
        "# MediaTek LK Patch Verification Report",
        "",
        f"- **Mode:** `{mode_str}`",
        f"- **Success:** `{result.success}`",
        f"- **Timestamp (UTC):** `{result.timestamp_utc}`",
        "",
        "## 1. File Integrity & Checksums",
        "",
        f"- **Original Binary:** `{result.original_path}` (`{result.original_size:,}` bytes)",
        f"- **Original SHA-256:** `{result.original_sha256}`",
        f"- **Original MD5:** `{result.original_md5}`",
        f"- **Automatic Backup:** `{result.backup_path or 'N/A (dry-run)'}`",
        f"- **Patched Binary:** `{result.output_path or 'N/A (dry-run)'}` (`{result.patched_size or 0:,}` bytes)",
        f"- **Patched SHA-256:** `{result.patched_sha256 or 'N/A'}`",
        f"- **Patched MD5:** `{result.patched_md5 or 'N/A'}`",
        "",
        "## 2. Patch Site & Byte Modification",
        "",
        f"- **Integration VA:** `0x{result.integration_address:08x}`" if result.integration_address is not None else "- **Integration VA:** `UNKNOWN`",
        f"- **File Offset:** `0x{result.file_offset:x}`" if result.file_offset is not None else "- **File Offset:** `UNKNOWN`",
        f"- **ISA State:** `{result.isa.value if result.isa else 'UNKNOWN'}`",
        f"- **Original Bytes:** `{result.original_bytes_hex}`",
        f"- **Replacement Bytes:** `{result.replacement_bytes_hex}`",
        f"- **Total Changed Bytes:** `{result.changed_byte_count}`",
        "",
        "## 3. Disassembly Comparison (Before vs After)",
        "",
        "### Before Patch",
        "```asm",
    ]
    for r in result.before_disassembly:
        mark = ">>>" if result.integration_address is not None and int(r["address"], 16) == result.integration_address else "   "
        lines.append(f"{mark} {r['address']}  {r['bytes']:<8}  {r['mnemonic']:<8} {r['operands']}")
    lines += ["```", "", "### After Patch", "```asm"]
    for r in result.after_disassembly:
        mark = ">>>" if result.integration_address is not None and int(r["address"], 16) == result.integration_address else "   "
        lines.append(f"{mark} {r['address']}  {r['bytes']:<8}  {r['mnemonic']:<8} {r['operands']}")
    lines += ["```"]
    if result.extra_regions:
        lines += ["", "### Extra Patch Regions", "", "| Name | Address | File Offset | Size | Replacement SHA-256 |", "|---|---|---|---|---|"]
        for er in result.extra_regions:
            lines.append(
                f"| `{er['name']}` | `{er['address']}` | `{er['file_offset']}` | `{er['size']}` B | `{er['replacement_sha256']}` |"
            )
    lines += ["", "## 4. Static Validation Checks", "", "| Check | Passed | Detail |", "|---|---|---|"]
    for c in result.post_checks:
        lines.append(f"| `{c['check']}` | `{c['passed']}` | {c['detail']} |")

    lines += ["", "## 5. Cert2 Secure-Boot Certificate Bypass", ""]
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
        "## 6. Verification Stage Status",
        "",
        f"1. **Analysis Completed:** `{st.get('1_analysis_completed', False)}`",
        f"2. **Patch Generated:** `{st.get('2_patch_generated', False)}`",
        f"3. **Patch Statically Validated:** `{st.get('3_patch_statically_validated', False)}`",
        f"4. **Emulator Tested:** `{st.get('4_emulator_tested', False)}` _(Not performed by static tool)_",
        f"5. **Physical Hardware Boot-Tested:** `{st.get('5_physical_hardware_boot_tested', False)}` _(Not performed by static tool)_",
    ]

    if result.warnings:
        lines += ["", "## 7. Warnings & Caveats", ""]
        for w in result.warnings:
            lines.append(f"- {w}")

    if result.errors:
        lines += ["", "## Errors", ""]
        for e in result.errors:
            lines.append(f"- {e}")

    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return str(out.resolve())
