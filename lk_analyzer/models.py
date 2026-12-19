from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class ConfidenceLevel(str, Enum):


    CONFIRMED = "CONFIRMED"
    INFERRED = "INFERRED"
    UNKNOWN = "UNKNOWN"


class Architecture(str, Enum):
    ARM32 = "ARM32"
    ARM64 = "ARM64"
    UNKNOWN = "UNKNOWN"


class InstructionSet(str, Enum):
    ARM = "ARM"
    THUMB = "Thumb"
    ARM_THUMB_MIXED = "ARM+Thumb"
    AARCH64 = "AArch64"
    UNKNOWN = "Unknown"


class ImageFormat(str, Enum):
    MTK_MKIMG_V1 = "MTK_MKIMG_V1"
    MTK_MKIMG_V2 = "MTK_MKIMG_V2"
    MTK_MKIMG_MULTI = "MTK_MKIMG_MULTI"
    ELF32 = "ELF32"
    ELF64 = "ELF64"
    RAW_BINARY = "RAW_BINARY"
    UNKNOWN = "UNKNOWN"


class RegionKind(str, Enum):
    HEADER = "HEADER"
    VECTOR_TABLE = "VECTOR_TABLE"
    CODE_ARM = "CODE_ARM"
    CODE_THUMB = "CODE_THUMB"
    CODE_AARCH64 = "CODE_AARCH64"
    CODE_MIXED = "CODE_MIXED"
    RODATA = "RODATA"
    DATA = "DATA"
    BSS = "BSS"
    POINTER_TABLE = "POINTER_TABLE"
    FOOTER = "FOOTER"
    UNKNOWN = "UNKNOWN"


class XRefType(str, Enum):
    CALL = "CALL"
    BRANCH = "BRANCH"
    COND_BRANCH = "COND_BRANCH"
    STRING_REF = "STRING_REF"
    DATA_REF = "DATA_REF"
    FUNC_PTR = "FUNC_PTR"
    TABLE_REF = "TABLE_REF"


class SubsystemCategory(str, Enum):
    BOOT_INIT = "boot_init"
    BOOT_MODE = "boot_mode"
    KERNEL_LOAD = "kernel_load"
    RECOVERY_LOAD = "recovery_load"
    FASTBOOT = "fastboot"
    DISPLAY = "display"
    INPUT = "input"
    USB = "usb"
    CHARGING_HW = "charging_hw"
    CHARGING_UI = "charging_ui"
    SECURITY_VERIFY = "security_verify"
    STORAGE = "storage"


@dataclass
class Evidence:


    source: str
    detail: str
    address: Optional[int] = None
    weight: float = 1.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source": self.source,
            "detail": self.detail,
            "address": f"0x{self.address:08x}" if self.address is not None else None,
            "weight": round(self.weight, 3),
        }


@dataclass
class MKIMGPartInfo:


    index: int
    name: str
    magic: int
    header_offset: int
    header_size: int
    payload_offset: int
    payload_size: int
    load_address: Optional[int]
    mode: int
    is_extended: bool = False
    hdr_version: Optional[int] = None
    img_type: Optional[int] = None
    align_size: Optional[int] = None
    is_lk_candidate: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "index": self.index,
            "name": self.name,
            "magic": f"0x{self.magic:08x}",
            "header_offset": f"0x{self.header_offset:x}",
            "header_size": self.header_size,
            "payload_offset": f"0x{self.payload_offset:x}",
            "payload_size": self.payload_size,
            "load_address": f"0x{self.load_address:08x}" if self.load_address is not None else None,
            "mode": f"0x{self.mode:08x}",
            "is_extended": self.is_extended,
            "hdr_version": self.hdr_version,
            "img_type": f"0x{self.img_type:x}" if self.img_type is not None else None,
            "align_size": self.align_size,
            "is_lk_candidate": self.is_lk_candidate,
        }


@dataclass
class ELFSectionInfo:
    name: str
    sh_type: str
    vaddr: int
    file_offset: int
    size: int
    flags: int
    is_executable: bool
    is_writable: bool
    is_alloc: bool

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "type": self.sh_type,
            "vaddr": f"0x{self.vaddr:08x}",
            "file_offset": f"0x{self.file_offset:x}",
            "size": self.size,
            "flags": f"0x{self.flags:x}",
            "executable": self.is_executable,
            "writable": self.is_writable,
            "alloc": self.is_alloc,
        }


@dataclass
class ELFSegmentInfo:
    p_type: str
    vaddr: int
    paddr: int
    file_offset: int
    filesz: int
    memsz: int
    flags: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "type": self.p_type,
            "vaddr": f"0x{self.vaddr:08x}",
            "paddr": f"0x{self.paddr:08x}",
            "file_offset": f"0x{self.file_offset:x}",
            "filesz": self.filesz,
            "memsz": self.memsz,
            "flags": self.flags,
        }


@dataclass
class ELFSymbolInfo:
    name: str
    address: int
    size: int
    sym_type: str
    binding: str
    is_thumb: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "address": f"0x{self.address:08x}",
            "size": self.size,
            "type": self.sym_type,
            "binding": self.binding,
            "is_thumb": self.is_thumb,
        }


@dataclass
class ContainerInfo:


    file_path: str
    file_size: int
    sha256: str
    md5: str
    image_format: ImageFormat
    payload_offset: int
    payload_size: int
    selected_part_index: int = 0
    mkimg_parts: List[MKIMGPartInfo] = field(default_factory=list)
    elf_machine: Optional[str] = None
    elf_entry: Optional[int] = None
    elf_class: Optional[int] = None
    elf_endianness: str = "little"
    elf_sections: List[ELFSectionInfo] = field(default_factory=list)
    elf_segments: List[ELFSegmentInfo] = field(default_factory=list)
    elf_symbols: List[ELFSymbolInfo] = field(default_factory=list)
    footers: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "file_path": self.file_path,
            "file_size": self.file_size,
            "sha256": self.sha256,
            "md5": self.md5,
            "image_format": self.image_format.value,
            "payload_offset": f"0x{self.payload_offset:x}",
            "payload_size": self.payload_size,
            "selected_part_index": self.selected_part_index,
            "mkimg_parts": [p.to_dict() for p in self.mkimg_parts],
            "elf_machine": self.elf_machine,
            "elf_entry": f"0x{self.elf_entry:08x}" if self.elf_entry is not None else None,
            "elf_class": self.elf_class,
            "elf_endianness": self.elf_endianness,
            "elf_sections": [s.to_dict() for s in self.elf_sections],
            "elf_segments": [s.to_dict() for s in self.elf_segments],
            "elf_symbol_count": len(self.elf_symbols),
            "footers": self.footers,
            "warnings": self.warnings,
        }


@dataclass
class ArchDetectionResult:
    architecture: Architecture
    instruction_set: InstructionSet
    confidence: ConfidenceLevel
    endianness: str = "little"
    has_vector_table: bool = False
    vector_table_offset: Optional[int] = None
    arm_instruction_score: float = 0.0
    thumb_instruction_score: float = 0.0
    arm64_instruction_score: float = 0.0
    evidence: List[Evidence] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "architecture": self.architecture.value,
            "instruction_set": self.instruction_set.value,
            "confidence": self.confidence.value,
            "endianness": self.endianness,
            "has_vector_table": self.has_vector_table,
            "vector_table_offset": (
                f"0x{self.vector_table_offset:x}" if self.vector_table_offset is not None else None
            ),
            "scores": {
                "arm": round(self.arm_instruction_score, 3),
                "thumb": round(self.thumb_instruction_score, 3),
                "arm64": round(self.arm64_instruction_score, 3),
            },
            "evidence": [e.to_dict() for e in self.evidence],
        }


@dataclass
class LinkerSymbolsInfo:


    code_start: Optional[int] = None
    data_start_rom: Optional[int] = None
    data_start: Optional[int] = None
    data_end: Optional[int] = None
    bss_start: Optional[int] = None
    bss_end: Optional[int] = None
    boot_arg_addr: Optional[int] = None
    stack_top: Optional[int] = None
    kmain_addr: Optional[int] = None
    kmain_is_thumb: Optional[bool] = None
    reloc_continuation_va: Optional[int] = None
    confidence: ConfidenceLevel = ConfidenceLevel.UNKNOWN
    evidence: List[Evidence] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        def _fmt(val: Optional[int]) -> Optional[str]:
            return f"0x{val:08x}" if val is not None else None

        return {
            "code_start": _fmt(self.code_start),
            "data_start_rom": _fmt(self.data_start_rom),
            "data_start": _fmt(self.data_start),
            "data_end": _fmt(self.data_end),
            "bss_start": _fmt(self.bss_start),
            "bss_end": _fmt(self.bss_end),
            "boot_arg_addr": _fmt(self.boot_arg_addr),
            "stack_top": _fmt(self.stack_top),
            "kmain_addr": _fmt(self.kmain_addr),
            "kmain_is_thumb": self.kmain_is_thumb,
            "reloc_continuation_va": _fmt(self.reloc_continuation_va),
            "confidence": self.confidence.value,
            "evidence": [e.to_dict() for e in self.evidence],
        }


@dataclass
class BaseAddressResult:


    base_address: Optional[int]
    base_confidence: ConfidenceLevel
    load_address: Optional[int]
    load_confidence: ConfidenceLevel
    entry_point: Optional[int]
    entry_confidence: ConfidenceLevel
    entry_is_thumb: bool = False
    linker_symbols: LinkerSymbolsInfo = field(default_factory=LinkerSymbolsInfo)
    candidate_bases: List[Dict[str, Any]] = field(default_factory=list)
    evidence: List[Evidence] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        def _fmt(val: Optional[int]) -> Optional[str]:
            return f"0x{val:08x}" if val is not None else None

        return {
            "base_address": _fmt(self.base_address),
            "base_confidence": self.base_confidence.value,
            "load_address": _fmt(self.load_address),
            "load_confidence": self.load_confidence.value,
            "entry_point": _fmt(self.entry_point),
            "entry_confidence": self.entry_confidence.value,
            "entry_is_thumb": self.entry_is_thumb,
            "linker_symbols": self.linker_symbols.to_dict(),
            "candidate_bases": self.candidate_bases,
            "evidence": [e.to_dict() for e in self.evidence],
        }


@dataclass
class BinaryRegion:
    name: str
    kind: RegionKind
    vaddr: int
    file_offset: Optional[int]
    size: int
    confidence: ConfidenceLevel
    notes: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "kind": self.kind.value,
            "vaddr": f"0x{self.vaddr:08x}",
            "end_vaddr": f"0x{self.vaddr + self.size:08x}",
            "file_offset": f"0x{self.file_offset:x}" if self.file_offset is not None else None,
            "size": self.size,
            "confidence": self.confidence.value,
            "notes": self.notes,
        }


@dataclass
class StringEntry:
    vaddr: int
    file_offset: int
    value: str
    encoding: str = "ascii"
    tags: List[str] = field(default_factory=list)
    xref_functions: List[int] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "vaddr": f"0x{self.vaddr:08x}",
            "file_offset": f"0x{self.file_offset:x}",
            "value": self.value,
            "encoding": self.encoding,
            "tags": self.tags,
            "xref_functions": [f"0x{a:08x}" for a in self.xref_functions],
        }


@dataclass
class XRef:
    source_addr: int
    source_func: Optional[int]
    target_addr: int
    xref_type: XRefType
    instruction: str = ""
    target_preview: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source_addr": f"0x{self.source_addr:08x}",
            "source_func": f"0x{self.source_func:08x}" if self.source_func is not None else None,
            "target_addr": f"0x{self.target_addr:08x}",
            "type": self.xref_type.value,
            "instruction": self.instruction,
            "target_preview": self.target_preview,
        }


@dataclass
class BranchInfo:
    source_addr: int
    target_addr: Optional[int]
    mnemonic: str
    op_str: str
    is_call: bool
    is_conditional: bool
    is_indirect: bool
    switches_isa: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source_addr": f"0x{self.source_addr:08x}",
            "target_addr": f"0x{self.target_addr:08x}" if self.target_addr is not None else None,
            "mnemonic": self.mnemonic,
            "op_str": self.op_str,
            "is_call": self.is_call,
            "is_conditional": self.is_conditional,
            "is_indirect": self.is_indirect,
            "switches_isa": self.switches_isa,
        }


@dataclass
class AppDescriptorInfo:


    table_vaddr: int
    name: str
    name_vaddr: int
    init_func: Optional[int]
    init_is_thumb: bool
    entry_func: Optional[int]
    entry_is_thumb: bool
    flags: int
    confidence: ConfidenceLevel

    def to_dict(self) -> Dict[str, Any]:
        return {
            "table_vaddr": f"0x{self.table_vaddr:08x}",
            "name": self.name,
            "name_vaddr": f"0x{self.name_vaddr:08x}",
            "init_func": f"0x{self.init_func:08x}" if self.init_func is not None else None,
            "init_is_thumb": self.init_is_thumb,
            "entry_func": f"0x{self.entry_func:08x}" if self.entry_func is not None else None,
            "entry_is_thumb": self.entry_is_thumb,
            "flags": f"0x{self.flags:x}",
            "confidence": self.confidence.value,
        }


@dataclass
class FunctionInfo:
    address: int
    end_address: int
    size: int
    isa: InstructionSet
    name: str
    name_confidence: ConfidenceLevel
    boundary_confidence: ConfidenceLevel
    discovery_source: str
    instruction_count: int = 0
    callers: List[int] = field(default_factory=list)
    callees: List[int] = field(default_factory=list)
    string_refs: List[str] = field(default_factory=list)
    string_ref_addrs: List[int] = field(default_factory=list)
    data_refs: List[int] = field(default_factory=list)
    branches: List[BranchInfo] = field(default_factory=list)
    subsystem_tags: List[str] = field(default_factory=list)
    evidence: List[Evidence] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "address": f"0x{self.address:08x}",
            "end_address": f"0x{self.end_address:08x}",
            "size": self.size,
            "isa": self.isa.value,
            "name": self.name,
            "name_confidence": self.name_confidence.value,
            "boundary_confidence": self.boundary_confidence.value,
            "discovery_source": self.discovery_source,
            "instruction_count": self.instruction_count,
            "callers": [f"0x{c:08x}" for c in self.callers],
            "callees": [f"0x{c:08x}" for c in self.callees],
            "string_refs": self.string_refs[:25],
            "string_ref_count": len(self.string_refs),
            "data_ref_count": len(self.data_refs),
            "branch_count": len(self.branches),
            "subsystem_tags": self.subsystem_tags,
            "evidence": [e.to_dict() for e in self.evidence],
        }


@dataclass
class SubsystemFinding:


    role: str
    category: SubsystemCategory
    address: Optional[int]
    function_name: Optional[str]
    confidence: ConfidenceLevel
    summary: str
    isa: Optional[InstructionSet] = None
    alternative_candidates: List[Dict[str, Any]] = field(default_factory=list)
    evidence: List[Evidence] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "role": self.role,
            "category": self.category.value,
            "address": f"0x{self.address:08x}" if self.address is not None else None,
            "function_name": self.function_name,
            "confidence": self.confidence.value,
            "isa": self.isa.value if self.isa else None,
            "summary": self.summary,
            "alternative_candidates": self.alternative_candidates,
            "evidence": [e.to_dict() for e in self.evidence],
        }


@dataclass
class BootFlowStep:
    stage: str
    role: str
    address: Optional[int]
    function_name: str
    confidence: ConfidenceLevel
    next_targets: List[str] = field(default_factory=list)
    notes: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "stage": self.stage,
            "role": self.role,
            "address": f"0x{self.address:08x}" if self.address is not None else None,
            "function_name": self.function_name,
            "confidence": self.confidence.value,
            "next_targets": self.next_targets,
            "notes": self.notes,
        }


@dataclass
class ExternalEvidenceSummary:
    source_path: str
    source_type: str
    total_entries: int
    validated_entries: int
    rejected_entries: int
    notes: List[str] = field(default_factory=list)
    runtime_hints: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class BootModeVariableInfo:
    ref_address: Optional[int] = None
    variable_address: Optional[int] = None
    confidence: ConfidenceLevel = ConfidenceLevel.UNKNOWN
    normal_value: int = 0
    fastboot_value: Optional[int] = None
    recovery_value: Optional[int] = None
    download_value: Optional[int] = None
    writer_functions: List[int] = field(default_factory=list)
    reader_functions: List[int] = field(default_factory=list)
    evidence: List[Evidence] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        def _fmt(v: Optional[int]) -> Optional[str]:
            return f"0x{v:08x}" if v is not None else None

        return {
            "ref_address": _fmt(self.ref_address),
            "variable_address": _fmt(self.variable_address),
            "confidence": self.confidence.value,
            "mode_values": {
                "normal": self.normal_value,
                "fastboot": self.fastboot_value,
                "recovery": self.recovery_value,
                "download": self.download_value,
            },
            "writer_functions": [f"0x{a:08x}" for a in self.writer_functions],
            "reader_functions": [f"0x{a:08x}" for a in self.reader_functions],
            "evidence": [e.to_dict() for e in self.evidence],
        }


@dataclass
class InitSequenceItem:
    order: int
    orchestrator_func: int
    call_site: int
    target_addr: int
    target_name: str
    label: str
    relative_to_boot_mode_select: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "order": self.order,
            "orchestrator_func": f"0x{self.orchestrator_func:08x}",
            "call_site": f"0x{self.call_site:08x}",
            "target_addr": f"0x{self.target_addr:08x}",
            "target_name": self.target_name,
            "label": self.label,
            "relative_to_boot_mode_select": self.relative_to_boot_mode_select,
        }


@dataclass
class BootDecisionBranch:
    function_addr: int
    function_name: str
    instruction_addr: int
    condition: str
    target_addr: Optional[int]
    target_name: str
    outcome: str
    confidence: ConfidenceLevel

    def to_dict(self) -> Dict[str, Any]:
        return {
            "function_addr": f"0x{self.function_addr:08x}",
            "function_name": self.function_name,
            "instruction_addr": f"0x{self.instruction_addr:08x}",
            "condition": self.condition,
            "target_addr": f"0x{self.target_addr:08x}" if self.target_addr is not None else None,
            "target_name": self.target_name,
            "outcome": self.outcome,
            "confidence": self.confidence.value,
        }


@dataclass
class ReusableFunctionEntry:
    capability: str
    address: Optional[int]
    function_name: Optional[str]
    isa: Optional[InstructionSet]
    confidence: ConfidenceLevel
    reusable: bool
    usage_notes: str
    evidence: List[Evidence] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "capability": self.capability,
            "address": f"0x{self.address:08x}" if self.address is not None else None,
            "function_name": self.function_name,
            "isa": self.isa.value if self.isa else None,
            "confidence": self.confidence.value,
            "reusable": self.reusable,
            "usage_notes": self.usage_notes,
            "evidence": [e.to_dict() for e in self.evidence],
        }


@dataclass
class IntegrationPointCandidate:
    rank: int
    strategy: str
    function_addr: int
    function_name: str
    integration_addr: int
    file_offset: Optional[int]
    isa: InstructionSet
    confidence: ConfidenceLevel
    original_bytes_hex: str
    original_instruction: str
    context_disassembly: List[Dict[str, str]]
    pre_initialized_subsystems: List[str]
    post_initialized_subsystems: List[str]
    preserved_mechanisms: List[str]
    rationale: str
    caveats: List[str]
    suggested_target_addr: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rank": self.rank,
            "strategy": self.strategy,
            "function_addr": f"0x{self.function_addr:08x}",
            "function_name": self.function_name,
            "integration_addr": f"0x{self.integration_addr:08x}",
            "file_offset": f"0x{self.file_offset:x}" if self.file_offset is not None else None,
            "isa": self.isa.value,
            "confidence": self.confidence.value,
            "original_bytes_hex": self.original_bytes_hex,
            "original_instruction": self.original_instruction,
            "suggested_target_addr": (
                f"0x{self.suggested_target_addr:08x}" if self.suggested_target_addr is not None else None
            ),
            "context_disassembly": self.context_disassembly,
            "pre_initialized_subsystems": self.pre_initialized_subsystems,
            "post_initialized_subsystems": self.post_initialized_subsystems,
            "preserved_mechanisms": self.preserved_mechanisms,
            "rationale": self.rationale,
            "caveats": self.caveats,
        }


@dataclass
class BootFlowReconstruction:
    normal_boot_entry: Optional[int] = None
    boot_decision_function: Optional[int] = None
    boot_menu_gate_function: Optional[int] = None
    built_in_boot_menu_function: Optional[int] = None
    kernel_storage_loader: Optional[int] = None
    recovery_loader: Optional[int] = None
    fastboot_entry: Optional[int] = None
    kernel_handoff_function: Optional[int] = None
    boot_mode_var: BootModeVariableInfo = field(default_factory=BootModeVariableInfo)
    init_timeline: List[InitSequenceItem] = field(default_factory=list)
    decision_branches: List[BootDecisionBranch] = field(default_factory=list)
    reusable_functions: List[ReusableFunctionEntry] = field(default_factory=list)
    integration_candidates: List[IntegrationPointCandidate] = field(default_factory=list)
    ascii_diagram: str = ""
    mermaid_diagram: str = ""
    summary: str = ""

    def to_dict(self) -> Dict[str, Any]:
        def _fmt(v: Optional[int]) -> Optional[str]:
            return f"0x{v:08x}" if v is not None else None

        return {
            "key_functions": {
                "normal_boot_entry": _fmt(self.normal_boot_entry),
                "boot_decision_function": _fmt(self.boot_decision_function),
                "boot_menu_gate_function": _fmt(self.boot_menu_gate_function),
                "built_in_boot_menu_function": _fmt(self.built_in_boot_menu_function),
                "kernel_storage_loader": _fmt(self.kernel_storage_loader),
                "recovery_loader": _fmt(self.recovery_loader),
                "fastboot_entry": _fmt(self.fastboot_entry),
                "kernel_handoff_function": _fmt(self.kernel_handoff_function),
            },
            "boot_mode_variable": self.boot_mode_var.to_dict(),
            "init_timeline": [i.to_dict() for i in self.init_timeline],
            "decision_branches": [d.to_dict() for d in self.decision_branches],
            "reusable_functions": [r.to_dict() for r in self.reusable_functions],
            "integration_candidates": [c.to_dict() for c in self.integration_candidates],
            "ascii_diagram": self.ascii_diagram,
            "mermaid_diagram": self.mermaid_diagram,
            "summary": self.summary,
        }


@dataclass
class AnalysisReport:
    tool_version: str
    phase: str
    analysis_status: str
    timestamp_utc: str
    container: ContainerInfo
    arch: ArchDetectionResult
    base_info: BaseAddressResult
    soc_hints: List[str] = field(default_factory=list)
    source_files: List[str] = field(default_factory=list)
    regions: List[BinaryRegion] = field(default_factory=list)
    app_descriptors: List[AppDescriptorInfo] = field(default_factory=list)
    functions: Dict[int, FunctionInfo] = field(default_factory=dict)
    strings: List[StringEntry] = field(default_factory=list)
    xrefs: List[XRef] = field(default_factory=list)
    subsystem_findings: List[SubsystemFinding] = field(default_factory=list)
    boot_flow: List[BootFlowStep] = field(default_factory=list)
    boot_flow_reconstruction: Optional[BootFlowReconstruction] = None
    charging_assessment: Dict[str, Any] = field(default_factory=dict)
    display_input_assessment: Dict[str, Any] = field(default_factory=dict)
    external_evidence: List[ExternalEvidenceSummary] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    stats: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self, include_all_strings: bool = False, include_all_xrefs: bool = False) -> Dict[str, Any]:
        return {
            "tool_version": self.tool_version,
            "phase": self.phase,
            "analysis_status": self.analysis_status,
            "timestamp_utc": self.timestamp_utc,
            "binary_modified": False,
            "container": self.container.to_dict(),
            "architecture": self.arch.to_dict(),
            "addressing": self.base_info.to_dict(),
            "soc_hints": self.soc_hints,
            "source_files": self.source_files,
            "stats": self.stats,
            "regions": [r.to_dict() for r in self.regions],
            "app_descriptors": [a.to_dict() for a in self.app_descriptors],
            "boot_flow": [s.to_dict() for s in self.boot_flow],
            "boot_flow_reconstruction": (
                self.boot_flow_reconstruction.to_dict() if self.boot_flow_reconstruction else None
            ),
            "subsystem_findings": [f.to_dict() for f in self.subsystem_findings],
            "display_input_assessment": self.display_input_assessment,
            "charging_assessment": self.charging_assessment,
            "external_evidence": [e.to_dict() for e in self.external_evidence],
            "warnings": self.warnings,
            "functions": [
                self.functions[addr].to_dict() for addr in sorted(self.functions.keys())
            ],
            "strings": [
                s.to_dict()
                for s in (self.strings if include_all_strings else [s for s in self.strings if s.tags])
            ],
            "xrefs": [x.to_dict() for x in self.xrefs] if include_all_xrefs else [],
        }
