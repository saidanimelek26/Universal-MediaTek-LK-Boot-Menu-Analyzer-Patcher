from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from .engine import AnalysisSession
from .models import InstructionSet


ORANGE_WARNING_REPLACEMENT = bytes.fromhex("00207047")
ORANGE_WARNING_SIZE = 4


@dataclass(frozen=True)
class BootWarningPatch:
    address: int
    file_offset: int
    size: int
    original_bytes: bytes
    replacement_bytes: bytes
    function_name: str
    evidence: Tuple[str, ...]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": "orange_state_warning_disable",
            "address": f"0x{self.address:08x}",
            "file_offset": f"0x{self.file_offset:x}",
            "size": self.size,
            "original_bytes": self.original_bytes.hex(),
            "replacement_bytes": self.replacement_bytes.hex(),
            "original_sha256": hashlib.sha256(self.original_bytes).hexdigest(),
            "replacement_sha256": hashlib.sha256(self.replacement_bytes).hexdigest(),
            "function_name": self.function_name,
            "evidence": list(self.evidence),
        }


def config_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value != 0
    if isinstance(value, str):
        return value.strip().strip('"').lower() in ("y", "yes", "true", "1", "on")
    return False


def _warning_evidence(string_refs: List[str]) -> List[str]:
    refs = [str(s).strip() for s in string_refs]
    lows = [s.lower() for s in refs]
    evidence: List[str] = []
    if any(s == "orange_state_warning" for s in lows):
        evidence.append("orange_state_warning")
    if any(s == "orange state" for s in lows):
        evidence.append("Orange State")
    if any("your device has been unlocked" in s for s in lows):
        evidence.append("Your device has been unlocked")
    return evidence


def discover_orange_state_warning_patch(
    session: AnalysisSession,
) -> Tuple[Optional[BootWarningPatch], Optional[str]]:
    candidates: List[BootWarningPatch] = []
    for va in sorted(session.report.functions):
        fn = session.report.functions[va]
        if fn.isa != InstructionSet.THUMB or fn.size < ORANGE_WARNING_SIZE:
            continue
        if not fn.callers:
            continue
        evidence = _warning_evidence(list(fn.string_refs))
        if not evidence:
            continue
        has_tag = "orange_state_warning" in evidence
        has_title = "Orange State" in evidence
        has_unlocked = "Your device has been unlocked" in evidence
        if not (has_tag or has_unlocked or (has_title and has_unlocked)):
            continue
        raw = session.addr_space.read_bytes(va, ORANGE_WARNING_SIZE)
        if raw is None or len(raw) != ORANGE_WARNING_SIZE:
            continue
        if raw == ORANGE_WARNING_REPLACEMENT:
            continue
        insns = session.disassembler.disasm_range(raw, va, InstructionSet.THUMB, detail=False, count=2)
        if not insns:
            continue
        foff = session.addr_space.va_to_file_offset(va)
        if foff is None:
            continue
        candidates.append(
            BootWarningPatch(
                address=va,
                file_offset=foff,
                size=ORANGE_WARNING_SIZE,
                original_bytes=bytes(raw),
                replacement_bytes=ORANGE_WARNING_REPLACEMENT,
                function_name=fn.name,
                evidence=tuple(evidence),
            )
        )
    if not candidates:
        return None, "orange state warning function was not verified in this LK image"
    if len(candidates) != 1:
        addrs = ", ".join(f"0x{c.address:08x}" for c in candidates)
        return None, f"multiple orange state warning candidates found ({addrs}); refusing ambiguous patch"
    return candidates[0], None


def _parse_config_int(value: Any) -> Optional[int]:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        text = value.strip().strip('"')
        if not text or text.lower() in ("unset", "none", "null", "unknown", "n"):
            return None
        try:
            return int(text, 0)
        except ValueError:
            return None
    return None


def resolve_orange_warning_patch(
    session: AnalysisSession,
    config: Dict[str, Any],
) -> Tuple[Optional[BootWarningPatch], Optional[str]]:
    addr = _parse_config_int(config.get("CONFIG_PATCH_ORANGE_WARNING_ADDR"))
    if addr is None:
        return discover_orange_state_warning_patch(session)
    fn = session.report.functions.get(addr)
    if fn is None or fn.isa != InstructionSet.THUMB or fn.size < ORANGE_WARNING_SIZE or not fn.callers:
        return None, f"configured orange warning address 0x{addr:08x} is not a verified Thumb function entry"
    size = _parse_config_int(config.get("CONFIG_PATCH_ORANGE_WARNING_SIZE"))
    if size != ORANGE_WARNING_SIZE:
        return None, "configured orange warning patch size must be 4 bytes"
    foff = session.addr_space.va_to_file_offset(addr)
    if foff is None:
        return None, f"configured orange warning address 0x{addr:08x} has no valid file offset"
    configured_foff = _parse_config_int(config.get("CONFIG_PATCH_ORANGE_WARNING_FILE_OFFSET"))
    if configured_foff is not None and configured_foff != foff:
        return None, "configured orange warning file offset does not match its address"
    original = session.addr_space.read_bytes(addr, ORANGE_WARNING_SIZE)
    if original is None or len(original) != ORANGE_WARNING_SIZE:
        return None, f"cannot read orange warning function entry at 0x{addr:08x}"
    expected_hash = config.get("CONFIG_PATCH_ORANGE_WARNING_ORIGINAL_SHA256")
    if not isinstance(expected_hash, str) or hashlib.sha256(original).hexdigest().lower() != expected_hash.lower():
        return None, "configured orange warning original SHA-256 does not match the target entry"
    repl_hex = config.get("CONFIG_PATCH_ORANGE_WARNING_REPLACEMENT_BYTES")
    try:
        replacement = bytes.fromhex(str(repl_hex).replace(" ", "")) if isinstance(repl_hex, str) else b""
    except ValueError:
        replacement = b""
    if replacement != ORANGE_WARNING_REPLACEMENT:
        return None, "configured orange warning replacement is not the verified return-zero stub"
    repl_hash = config.get("CONFIG_PATCH_ORANGE_WARNING_REPLACEMENT_SHA256")
    if not isinstance(repl_hash, str) or hashlib.sha256(replacement).hexdigest().lower() != repl_hash.lower():
        return None, "configured orange warning replacement SHA-256 does not match"
    return (
        BootWarningPatch(
            address=addr,
            file_offset=foff,
            size=ORANGE_WARNING_SIZE,
            original_bytes=bytes(original),
            replacement_bytes=replacement,
            function_name=fn.name,
            evidence=("configured", "orange_state_warning"),
        ),
        None,
    )


def orange_warning_config_from_patch(patch: BootWarningPatch) -> Dict[str, Any]:
    return {
        "CONFIG_PATCH_ORANGE_WARNING_ADDR": patch.address,
        "CONFIG_PATCH_ORANGE_WARNING_FILE_OFFSET": f"0x{patch.file_offset:x}",
        "CONFIG_PATCH_ORANGE_WARNING_SIZE": patch.size,
        "CONFIG_PATCH_ORANGE_WARNING_ORIGINAL_SHA256": hashlib.sha256(patch.original_bytes).hexdigest(),
        "CONFIG_PATCH_ORANGE_WARNING_REPLACEMENT_BYTES": patch.replacement_bytes.hex(),
        "CONFIG_PATCH_ORANGE_WARNING_REPLACEMENT_SHA256": hashlib.sha256(patch.replacement_bytes).hexdigest(),
    }
