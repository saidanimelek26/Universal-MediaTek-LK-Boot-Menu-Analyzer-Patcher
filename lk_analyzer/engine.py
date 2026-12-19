from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from . import __phase__, __version__
from .arch import DisassemblerBackend, detect_architecture
from .base_finder import find_base_and_entry
from .boot_flow import reconstruct_boot_flow
from .containers import LoadedBinary, load_lk_binary
from .disasm_engine import run_disassembly_and_xrefs
from .external_import import import_external_symbols, import_uart_boot_log
from .models import (
    AnalysisReport,
    ConfidenceLevel,
    ExternalEvidenceSummary,
    FunctionInfo,
    InstructionSet,
    XRef,
    XRefType,
)
from .regions import AddressSpace, segment_regions
from .strings import StringIndex, extract_strings
from .subsystems import analyze_subsystems_and_boot_flow


@dataclass
class AnalysisSession:


    loaded: LoadedBinary
    addr_space: AddressSpace
    disassembler: DisassemblerBackend
    string_index: StringIndex
    report: AnalysisReport

    def disassemble_function(self, func_addr: int, max_instructions: int = 300) -> List[Dict[str, str]]:

        fn = self.report.functions.get(func_addr)
        if fn is None:
            return []

        span = max(min(fn.size, 0x4000), 16)
        raw = self.addr_space.read_bytes(fn.address, span)
        if not raw:
            return []


        xrefs_by_src: Dict[int, List[XRef]] = {}
        for xr in self.report.xrefs:
            if xr.source_func == func_addr:
                xrefs_by_src.setdefault(xr.source_addr, []).append(xr)

        rows: List[Dict[str, str]] = []
        insns = self.disassembler.disasm_range(raw, fn.address, fn.isa, detail=False, count=max_instructions)
        for ins in insns:
            if ins.address >= fn.end_address and fn.size > 0:
                break
            ann_parts: List[str] = []
            for xr in xrefs_by_src.get(ins.address, []):
                if xr.xref_type == XRefType.STRING_REF:
                    ann_parts.append(f'STR "{xr.target_preview[:60]}"')
                elif xr.xref_type in (XRefType.CALL, XRefType.BRANCH, XRefType.FUNC_PTR):
                    tgt_fn = self.report.functions.get(xr.target_addr)
                    tname = tgt_fn.name if tgt_fn else f"0x{xr.target_addr:08x}"
                    ann_parts.append(f"{xr.xref_type.value} -> {tname}")
                elif xr.xref_type == XRefType.DATA_REF:
                    ann_parts.append(f"DATA 0x{xr.target_addr:08x}")

            rows.append(
                {
                    "address": f"0x{ins.address:08x}",
                    "bytes": ins.bytes.hex(),
                    "mnemonic": ins.mnemonic,
                    "operands": ins.op_str,
                    "annotation": " ; ".join(ann_parts),
                }
            )
        return rows


class LKAnalysisEngine:


    def analyze(
        self,
        file_path: str,
        part_index: Optional[int] = None,
        external_symbols_path: Optional[str] = None,
        uart_log_path: Optional[str] = None,
        reconstruct_phase2: bool = True,
        progress_cb: Optional[Callable[[int, str], None]] = None,
    ) -> AnalysisSession:
        def _progress(pct: int, msg: str) -> None:
            if progress_cb is not None:
                progress_cb(pct, msg)

        _progress(5, f"Loading binary read-only: {Path(file_path).name}")
        loaded = load_lk_binary(file_path, part_index=part_index)
        container = loaded.container
        warnings: List[str] = list(container.warnings)

        _progress(15, "Detecting CPU architecture and ARM/Thumb/AArch64 instruction sets...")
        arch_info = detect_architecture(loaded.payload, container)
        disasm = DisassemblerBackend(arch_info.architecture, endianness=arch_info.endianness)

        _progress(25, "Determining image base address, load address, entry point, and linker symbols...")
        base_info = find_base_and_entry(loaded.payload, container, arch_info)
        if base_info.base_address is None:
            warnings.append(
                "Base address could not be confirmed or reliably inferred (UNKNOWN); "
                "using relative offset 0x00000000 for disassembly."
            )

        addr_space = AddressSpace(loaded.payload, container, base_info.base_address)

        _progress(35, "Segmenting executable code, rodata, data, and BSS regions...")
        regions = segment_regions(addr_space, container, arch_info, base_info)

        _progress(45, "Extracting strings, SoC signatures, and embedded source paths...")
        strings, string_index, soc_hints, source_files = extract_strings(addr_space)

        _progress(55, "Running mode-aware recursive descent disassembly and XREF recovery...")
        disasm_res = run_disassembly_and_xrefs(
            addr_space=addr_space,
            container=container,
            arch_info=arch_info,
            base_info=base_info,
            regions=regions,
            string_index=string_index,
            disasm=disasm,
            progress_cb=lambda m: _progress(65, m),
        )


        ext_summaries: List[ExternalEvidenceSummary] = []
        if external_symbols_path:
            _progress(75, f"Validating external symbols from {Path(external_symbols_path).name}...")
            ext_summaries.append(
                import_external_symbols(external_symbols_path, addr_space, disasm, disasm_res.functions)
            )
        if uart_log_path:
            _progress(80, f"Cross-checking UART/runtime log from {Path(uart_log_path).name}...")
            ext_summaries.append(import_uart_boot_log(uart_log_path, string_index))

        _progress(85, "Classifying MediaTek LK subsystems and reconstructing boot execution flow...")
        subsystems, boot_flow, display_input_info, charging_info = analyze_subsystems_and_boot_flow(
            functions=disasm_res.functions,
            xrefs=disasm_res.xrefs,
            string_index=string_index,
            base_info=base_info,
            app_descriptors=disasm_res.app_descriptors,
        )


        funcs = disasm_res.functions.values()
        confirmed_fn_names = sum(1 for f in funcs if f.name_confidence == ConfidenceLevel.CONFIRMED)
        inferred_fn_names = sum(1 for f in funcs if f.name_confidence == ConfidenceLevel.INFERRED)
        unnamed_fns = sum(1 for f in funcs if f.name_confidence == ConfidenceLevel.UNKNOWN)
        thumb_fns = sum(1 for f in funcs if f.isa == InstructionSet.THUMB)
        arm_fns = sum(1 for f in funcs if f.isa == InstructionSet.ARM)
        arm64_fns = sum(1 for f in funcs if f.isa == InstructionSet.AARCH64)

        sub_confirmed = sum(1 for s in subsystems if s.confidence == ConfidenceLevel.CONFIRMED)
        sub_inferred = sum(1 for s in subsystems if s.confidence == ConfidenceLevel.INFERRED)
        sub_unknown = sum(1 for s in subsystems if s.confidence == ConfidenceLevel.UNKNOWN)


        post_sha256 = hashlib.sha256(Path(file_path).read_bytes()).hexdigest()
        if post_sha256 != container.sha256:
            warnings.append("WARNING: Input file hash changed externally during analysis!")

        stats = {
            "total_functions": len(disasm_res.functions),
            "confirmed_named_functions": confirmed_fn_names,
            "inferred_named_functions": inferred_fn_names,
            "unnamed_functions": unnamed_fns,
            "arm_functions": arm_fns,
            "thumb_functions": thumb_fns,
            "arm64_functions": arm64_fns,
            "total_strings": len(strings),
            "tagged_lk_strings": sum(1 for s in strings if s.tags),
            "total_xrefs": len(disasm_res.xrefs),
            "app_descriptors_found": len(disasm_res.app_descriptors),
            "subsystems_confirmed": sub_confirmed,
            "subsystems_inferred": sub_inferred,
            "subsystems_unknown": sub_unknown,
        }

        report = AnalysisReport(
            tool_version=__version__,
            phase=__phase__,
            analysis_status="ANALYSIS_COMPLETED_PHASE_ONE",
            timestamp_utc=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            container=container,
            arch=arch_info,
            base_info=base_info,
            soc_hints=soc_hints,
            source_files=source_files,
            regions=regions,
            app_descriptors=disasm_res.app_descriptors,
            functions=disasm_res.functions,
            strings=strings,
            xrefs=disasm_res.xrefs,
            subsystem_findings=subsystems,
            boot_flow=boot_flow,
            charging_assessment=charging_info,
            display_input_assessment=display_input_info,
            external_evidence=ext_summaries,
            warnings=warnings,
            stats=stats,
        )

        if reconstruct_phase2:
            _progress(92, "Phase 2: Reconstructing boot decision flow, g_boot_mode, and safe integration points...")
            recon = reconstruct_boot_flow(report, addr_space, disasm)
            report.boot_flow_reconstruction = recon
            report.analysis_status = "PHASE_ONE_AND_TWO_COMPLETED"
            report.stats["integration_candidates"] = len(recon.integration_candidates)
            report.stats["reusable_functions"] = sum(1 for r in recon.reusable_functions if r.reusable)

        _progress(100, "Analysis complete (read-only, binary untouched).")
        return AnalysisSession(
            loaded=loaded,
            addr_space=addr_space,
            disassembler=disasm,
            string_index=string_index,
            report=report,
        )
