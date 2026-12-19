from __future__ import annotations

import csv
import json
import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .arch import DisassemblerBackend
from .models import (
    Architecture,
    ConfidenceLevel,
    Evidence,
    ExternalEvidenceSummary,
    FunctionInfo,
    InstructionSet,
)
from .regions import AddressSpace
from .strings import StringIndex

_UART_RES_RE = re.compile(r"LCM\s+resolution:\s*(\d+)\s*x\s*(\d+)", re.IGNORECASE)
_UART_FB_RE = re.compile(r"(?:hardware address|fb_base|framebuffer)\s*[=:]\s*(0x[0-9a-fA-F]+|[0-9a-fA-F]{8})", re.IGNORECASE)
_UART_BOOTMODE_RE = re.compile(r"boot_mode\s*=\s*(\d+)", re.IGNORECASE)
_UART_BAT_VOLT_RE = re.compile(r"battery\s+voltage\s*\(\s*(\d+)\s*mV\s*\)", re.IGNORECASE)
_UART_LINUX_RE = re.compile(r"booting\s+linux\s*@\s*(0x[0-9a-fA-F]+),\s*ramdisk\s*@\s*(0x[0-9a-fA-F]+)", re.IGNORECASE)


def _parse_int(val: object) -> Optional[int]:
    if isinstance(val, int):
        return val
    if isinstance(val, str):
        s = val.strip()
        if not s:
            return None
        try:
            return int(s, 0)
        except ValueError:
            try:
                return int(s, 16)
            except ValueError:
                return None
    return None


def _load_symbol_rows(path: Path) -> List[Tuple[str, Optional[int], Optional[str]]]:
    rows: List[Tuple[str, Optional[int], Optional[str]]] = []
    if path.suffix.lower() == ".json":
        raw = json.loads(path.read_text(encoding="utf-8"))
        items = raw.get("symbols", raw.get("functions", raw)) if isinstance(raw, dict) else raw
        if not isinstance(items, list):
            raise ValueError("Symbol JSON must be a list or contain a 'symbols'/'functions' list.")
        for item in items:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name", "")).strip()
            addr = _parse_int(item.get("address", item.get("addr")))
            isa = item.get("isa") or item.get("mode")
            if name:
                rows.append((name, addr, str(isa) if isa else None))
    else:
        with path.open("r", encoding="utf-8", newline="") as fh:
            reader = csv.DictReader(fh)
            for rec in reader:
                low = {k.strip().lower(): (v or "").strip() for k, v in rec.items() if k}
                name = low.get("name") or low.get("symbol") or ""
                addr = _parse_int(low.get("address") or low.get("addr") or low.get("vaddr"))
                isa = low.get("isa") or low.get("mode") or None
                if name:
                    rows.append((name, addr, isa))
    return rows


def import_external_symbols(
    file_path: str,
    addr_space: AddressSpace,
    disasm: DisassemblerBackend,
    functions: Dict[int, FunctionInfo],
) -> ExternalEvidenceSummary:

    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"Symbol file not found: {file_path}")

    rows = _load_symbol_rows(path)
    validated = 0
    rejected = 0
    notes: List[str] = []

    for name, raw_addr, isa_hint in rows:
        if raw_addr is None:
            rejected += 1
            notes.append(f"REJECTED `{name}`: unparseable address.")
            continue

        is_thumb = False
        addr = raw_addr
        if disasm.architecture == Architecture.ARM32:
            if (addr & 1) == 1:
                is_thumb = True
                addr &= ~1
            elif isa_hint and "thumb" in isa_hint.lower():
                is_thumb = True


        if not addr_space.contains_va(addr):
            rejected += 1
            notes.append(
                f"REJECTED `{name}` @ 0x{addr:08x}: outside image virtual range "
                f"[0x{addr_space.base_address:08x}, 0x{addr_space.end_address:08x})."
            )
            continue


        if disasm.architecture == Architecture.ARM64 and (addr & 3) != 0:
            rejected += 1
            notes.append(f"REJECTED `{name}` @ 0x{addr:08x}: not 4-byte aligned for AArch64.")
            continue
        if disasm.architecture == Architecture.ARM32 and not is_thumb and (addr & 3) != 0:
            rejected += 1
            notes.append(f"REJECTED `{name}` @ 0x{addr:08x}: not 4-byte aligned for ARM mode.")
            continue


        isa = (
            InstructionSet.AARCH64
            if disasm.architecture == Architecture.ARM64
            else (InstructionSet.THUMB if is_thumb else InstructionSet.ARM)
        )
        sample = addr_space.read_bytes(addr, 12)
        if not sample or not list(disasm.disasm_lite(sample, addr, isa, count=1)):
            rejected += 1
            notes.append(f"REJECTED `{name}` @ 0x{addr:08x}: invalid {isa.value} instruction bytes.")
            continue

        validated += 1
        ev = Evidence(
            source="external_symbol_validated",
            detail=f"Imported from {path.name} and validated against binary bounds & {isa.value} decoding",
            address=addr,
            weight=0.85,
        )
        if addr in functions:
            fn = functions[addr]
            if fn.name_confidence != ConfidenceLevel.CONFIRMED:
                fn.name = name
                fn.name_confidence = ConfidenceLevel.INFERRED
            fn.evidence.append(ev)
        else:

            functions[addr] = FunctionInfo(
                address=addr,
                end_address=addr + 4,
                size=4,
                isa=isa,
                name=name,
                name_confidence=ConfidenceLevel.INFERRED,
                boundary_confidence=ConfidenceLevel.INFERRED,
                discovery_source="external_import",
                instruction_count=1,
                evidence=[ev],
            )

    return ExternalEvidenceSummary(
        source_path=str(path.resolve()),
        source_type="external_symbols",
        total_entries=len(rows),
        validated_entries=validated,
        rejected_entries=rejected,
        notes=notes[:50],
    )


def import_uart_boot_log(
    file_path: str,
    string_index: StringIndex,
) -> ExternalEvidenceSummary:

    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"UART log file not found: {file_path}")

    text = path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    hints: Dict[str, object] = {}
    notes: List[str] = []

    m_res = _UART_RES_RE.search(text)
    if m_res:
        hints["display_width"] = int(m_res.group(1))
        hints["display_height"] = int(m_res.group(2))

    m_fb = _UART_FB_RE.search(text)
    if m_fb:
        hints["runtime_framebuffer_hint"] = m_fb.group(1)

    m_bm = _UART_BOOTMODE_RE.search(text)
    if m_bm:
        hints["observed_boot_mode"] = int(m_bm.group(1))

    m_bv = _UART_BAT_VOLT_RE.search(text)
    if m_bv:
        hints["observed_battery_mv"] = int(m_bv.group(1))

    m_lin = _UART_LINUX_RE.search(text)
    if m_lin:
        hints["observed_kernel_addr"] = m_lin.group(1)
        hints["observed_ramdisk_addr"] = m_lin.group(2)


    static_literals = [s.value for s in string_index.entries if len(s.value) >= 12 and "%" not in s.value]
    matched_static = 0
    sample_matches: List[str] = []
    for lit in static_literals:
        if lit in text:
            matched_static += 1
            if len(sample_matches) < 8:
                sample_matches.append(lit)

    hints["matched_static_strings"] = matched_static
    hints["matched_samples"] = sample_matches

    if matched_static >= 3:
        notes.append(f"UART log correlates with target LK binary ({matched_static} exact static strings matched).")
    else:
        notes.append(
            f"Low correlation with target LK binary ({matched_static} static strings matched); "
            "verify that this UART log was captured from the same LK build."
        )

    return ExternalEvidenceSummary(
        source_path=str(path.resolve()),
        source_type="uart_boot_log",
        total_entries=len(lines),
        validated_entries=matched_static,
        rejected_entries=0,
        notes=notes,
        runtime_hints=hints,
    )
