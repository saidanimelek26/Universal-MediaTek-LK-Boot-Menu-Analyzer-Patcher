from __future__ import annotations

import re
import struct
from typing import List, Optional

from .models import (
    ArchDetectionResult,
    Architecture,
    BaseAddressResult,
    BinaryRegion,
    ConfidenceLevel,
    ContainerInfo,
    ImageFormat,
    InstructionSet,
    RegionKind,
)

_PRINTABLE_RUN_RE = re.compile(rb"[\x20-\x7e\t\r\n]{5,}")


class AddressSpace:


    def __init__(
        self,
        payload: bytes,
        container: ContainerInfo,
        base_address: Optional[int],
    ) -> None:
        self.payload = payload
        self.container = container
        self.base_address = base_address if base_address is not None else 0
        self.base_is_known = base_address is not None
        self.end_address = self.base_address + len(payload)
        self._elf_segments = (
            [s for s in container.elf_segments if s.p_type == "PT_LOAD" and s.filesz > 0]
            if container.image_format in (ImageFormat.ELF32, ImageFormat.ELF64)
            else []
        )

    def contains_va(self, vaddr: int) -> bool:
        return self.base_address <= vaddr < self.end_address

    def va_to_payload_offset(self, vaddr: int) -> Optional[int]:
        if not self.contains_va(vaddr):
            return None
        return vaddr - self.base_address

    def payload_offset_to_va(self, offset: int) -> int:
        return self.base_address + offset

    def va_to_file_offset(self, vaddr: int) -> Optional[int]:
        if self._elf_segments:
            for seg in self._elf_segments:
                if seg.vaddr <= vaddr < seg.vaddr + seg.filesz:
                    return seg.file_offset + (vaddr - seg.vaddr)
            return None
        poff = self.va_to_payload_offset(vaddr)
        if poff is None:
            return None
        return self.container.payload_offset + poff

    def read_bytes(self, vaddr: int, size: int) -> Optional[bytes]:
        poff = self.va_to_payload_offset(vaddr)
        if poff is None or poff + size > len(self.payload):
            return None
        return self.payload[poff : poff + size]

    def read_u32(self, vaddr: int) -> Optional[int]:
        raw = self.read_bytes(vaddr, 4)
        if raw is None:
            return None
        return struct.unpack("<I", raw)[0]

    def read_u64(self, vaddr: int) -> Optional[int]:
        raw = self.read_bytes(vaddr, 8)
        if raw is None:
            return None
        return struct.unpack("<Q", raw)[0]

    def read_ptr(self, vaddr: int, arch: Architecture) -> Optional[int]:
        return self.read_u64(vaddr) if arch == Architecture.ARM64 else self.read_u32(vaddr)


def segment_regions(
    addr_space: AddressSpace,
    container: ContainerInfo,
    arch_info: ArchDetectionResult,
    base_info: BaseAddressResult,
) -> List[BinaryRegion]:

    regions: List[BinaryRegion] = []
    payload = addr_space.payload
    base_va = addr_space.base_address


    if container.payload_offset > 0 and container.mkimg_parts:
        part = container.mkimg_parts[container.selected_part_index]
        regions.append(
            BinaryRegion(
                name=f"MKIMG_HEADER ({part.name})",
                kind=RegionKind.HEADER,
                vaddr=0,
                file_offset=part.header_offset,
                size=part.header_size,
                confidence=ConfidenceLevel.CONFIRMED,
                notes=f"MediaTek MKIMG header ({'v2/ext' if part.is_extended else 'v1'})",
            )
        )


    if container.image_format in (ImageFormat.ELF32, ImageFormat.ELF64) and container.elf_sections:
        for sec in container.elf_sections:
            if not sec.is_alloc or sec.size == 0:
                continue
            if sec.sh_type == "SHT_NOBITS" or sec.name == ".bss":
                kind = RegionKind.BSS
            elif sec.is_executable:
                if arch_info.architecture == Architecture.ARM64:
                    kind = RegionKind.CODE_AARCH64
                elif arch_info.instruction_set == InstructionSet.THUMB:
                    kind = RegionKind.CODE_THUMB
                elif arch_info.instruction_set == InstructionSet.ARM_THUMB_MIXED:
                    kind = RegionKind.CODE_MIXED
                else:
                    kind = RegionKind.CODE_ARM
            elif not sec.is_writable:
                kind = RegionKind.RODATA
            else:
                kind = RegionKind.DATA

            regions.append(
                BinaryRegion(
                    name=sec.name or "<unnamed>",
                    kind=kind,
                    vaddr=sec.vaddr,
                    file_offset=sec.file_offset if kind != RegionKind.BSS else None,
                    size=sec.size,
                    confidence=ConfidenceLevel.CONFIRMED,
                    notes=f"ELF section ({sec.sh_type})",
                )
            )
        return regions


    code_start_off = 0
    if arch_info.has_vector_table and arch_info.architecture == Architecture.ARM32:
        regions.append(
            BinaryRegion(
                name=".vectors",
                kind=RegionKind.VECTOR_TABLE,
                vaddr=base_va,
                file_offset=container.payload_offset,
                size=0x20,
                confidence=ConfidenceLevel.CONFIRMED,
                notes="ARM32 8-entry exception vector table",
            )
        )
        code_start_off = 0x20


    data_start_off = len(payload)
    linker = base_info.linker_symbols
    if (
        linker.data_start_rom is not None
        and base_info.base_address is not None
        and base_va < linker.data_start_rom < base_va + len(payload)
    ):
        data_start_off = linker.data_start_rom - base_va


    rodata_start_off = data_start_off
    block_sz = 0x1000
    consecutive_rodata = 0
    first_rodata_cand: Optional[int] = None
    ptr_size = 8 if arch_info.architecture == Architecture.ARM64 else 4

    for off in range(code_start_off, data_start_off, block_sz):
        chunk = payload[off : min(data_start_off, off + block_sz)]
        if len(chunk) < 256:
            break
        printable_bytes = sum(len(m.group()) for m in _PRINTABLE_RUN_RE.finditer(chunk))
        printable_ratio = printable_bytes / len(chunk)


        ptr_hits = 0
        if addr_space.base_is_known:
            fmt = "<Q" if ptr_size == 8 else "<I"
            usable = len(chunk) - (len(chunk) % ptr_size)
            for p_off in range(0, usable, ptr_size):
                w = struct.unpack_from(fmt, chunk, p_off)[0]
                if base_va <= (w & ~1) < base_va + len(payload):
                    ptr_hits += 1
        ptr_ratio = (ptr_hits * ptr_size) / len(chunk)

        is_rodata_like = printable_ratio >= 0.35 or (ptr_ratio >= 0.30 and off > len(payload) // 3)
        if is_rodata_like:
            if first_rodata_cand is None:
                first_rodata_cand = off
            consecutive_rodata += 1
            if consecutive_rodata >= 2 and rodata_start_off == data_start_off:
                rodata_start_off = first_rodata_cand
        else:
            consecutive_rodata = 0
            first_rodata_cand = None


    if rodata_start_off < data_start_off and rodata_start_off > code_start_off + 0x400:
        for probe in range(rodata_start_off - 0x1000, rodata_start_off, 0x100):
            if probe < code_start_off:
                continue
            sub = payload[probe : probe + 0x400]
            p_bytes = sum(len(m.group()) for m in _PRINTABLE_RUN_RE.finditer(sub))
            if p_bytes / max(1, len(sub)) >= 0.45:
                rodata_start_off = probe
                break

    code_kind = {
        InstructionSet.ARM: RegionKind.CODE_ARM,
        InstructionSet.THUMB: RegionKind.CODE_THUMB,
        InstructionSet.ARM_THUMB_MIXED: RegionKind.CODE_MIXED,
        InstructionSet.AARCH64: RegionKind.CODE_AARCH64,
    }.get(arch_info.instruction_set, RegionKind.UNKNOWN)

    if rodata_start_off > code_start_off:
        regions.append(
            BinaryRegion(
                name=".text (estimated)",
                kind=code_kind,
                vaddr=base_va + code_start_off,
                file_offset=container.payload_offset + code_start_off,
                size=rodata_start_off - code_start_off,
                confidence=ConfidenceLevel.INFERRED,
                notes=f"Primary executable code region ({arch_info.instruction_set.value})",
            )
        )

    if data_start_off > rodata_start_off:
        regions.append(
            BinaryRegion(
                name=".rodata (estimated)",
                kind=RegionKind.RODATA,
                vaddr=base_va + rodata_start_off,
                file_offset=container.payload_offset + rodata_start_off,
                size=data_start_off - rodata_start_off,
                confidence=ConfidenceLevel.INFERRED,
                notes="Read-only strings, format templates, and constant tables",
            )
        )

    if data_start_off < len(payload):
        regions.append(
            BinaryRegion(
                name=".data",
                kind=RegionKind.DATA,
                vaddr=base_va + data_start_off,
                file_offset=container.payload_offset + data_start_off,
                size=len(payload) - data_start_off,
                confidence=linker.confidence,
                notes="Initialized writable data / function pointer tables (from crt0 linker symbols)",
            )
        )

    if linker.bss_start is not None and linker.bss_end is not None and linker.bss_end > linker.bss_start:
        regions.append(
            BinaryRegion(
                name=".bss",
                kind=RegionKind.BSS,
                vaddr=linker.bss_start,
                file_offset=None,
                size=linker.bss_end - linker.bss_start,
                confidence=linker.confidence,
                notes="Zero-initialized runtime RAM region (not stored in binary image)",
            )
        )

    return regions
