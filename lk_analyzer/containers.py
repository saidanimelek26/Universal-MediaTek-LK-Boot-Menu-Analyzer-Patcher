from __future__ import annotations

import hashlib
import io
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Tuple

from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection

from .models import (
    ContainerInfo,
    ELFSectionInfo,
    ELFSegmentInfo,
    ELFSymbolInfo,
    ImageFormat,
    MKIMGPartInfo,
)

MKIMG_MAGIC = 0x58881688
MKIMG_EXT_MAGIC = 0x58891689
MKIMG_V1_HEADER_SIZE = 512
ELF_MAGIC = b"\x7fELF"
AVB_FOOTER_MAGIC = b"AVBf"
LK_PART_NAME_HINTS = ("lk", "lk2", "lk_a", "lk_b", "uboot", "bootloader", "bootldr")
NON_LK_PART_HINTS = ("cert", "dtb", "dtbo", "logo", "atf", "tee", "scp", "spm", "mcupm")


@dataclass
class LoadedBinary:


    raw_bytes: bytes
    payload: bytes
    container: ContainerInfo


def _align_up(value: int, alignment: int) -> int:
    if alignment <= 1:
        return value
    return (value + alignment - 1) & ~(alignment - 1)


def _decode_cstr(buf: bytes) -> str:
    raw = buf.split(b"\x00", 1)[0]
    return raw.decode("ascii", errors="replace").strip()


def _is_lk_part_name(name: str) -> bool:
    low = name.lower().strip()
    if not low:
        return False
    if any(low.startswith(bad) or bad in low for bad in NON_LK_PART_HINTS):
        return False
    return low in LK_PART_NAME_HINTS or low.startswith("lk")


def _parse_mkimg_header(data: bytes, offset: int, index: int) -> Optional[MKIMGPartInfo]:
    if offset + MKIMG_V1_HEADER_SIZE > len(data):
        return None
    magic, dsize = struct.unpack_from("<II", data, offset)
    if magic != MKIMG_MAGIC:
        return None

    name = _decode_cstr(data[offset + 8 : offset + 40])
    maddr, mode = struct.unpack_from("<II", data, offset + 40)
    ext_magic, hdr_sz, hdr_ver, img_type, _img_list_end, align_sz, dsize_ext, maddr_ext = (
        struct.unpack_from("<IIIIIIII", data, offset + 48)
    )

    is_extended = ext_magic == MKIMG_EXT_MAGIC and hdr_sz >= MKIMG_V1_HEADER_SIZE and hdr_sz <= 0x10000
    if is_extended:
        header_size = hdr_sz
        full_dsize = ((dsize_ext << 32) | dsize) if dsize_ext != 0xFFFFFFFF else dsize
        if maddr == 0xFFFFFFFF and (maddr_ext == 0xFFFFFFFF or maddr_ext == 0):
            load_addr = None
        elif maddr_ext not in (0, 0xFFFFFFFF):
            load_addr = (maddr_ext << 32) | maddr
        else:
            load_addr = maddr if maddr != 0xFFFFFFFF else None
        effective_align = align_sz if align_sz not in (0, 0xFFFFFFFF) else 16
    else:
        header_size = MKIMG_V1_HEADER_SIZE
        full_dsize = dsize
        load_addr = maddr if maddr not in (0, 0xFFFFFFFF) else None
        hdr_ver = None
        img_type = None
        effective_align = None

    payload_offset = offset + header_size
    if payload_offset > len(data):
        return None
    if full_dsize > len(data) - payload_offset:

        full_dsize = len(data) - payload_offset

    return MKIMGPartInfo(
        index=index,
        name=name or f"part_{index}",
        magic=magic,
        header_offset=offset,
        header_size=header_size,
        payload_offset=payload_offset,
        payload_size=full_dsize,
        load_address=load_addr,
        mode=mode,
        is_extended=is_extended,
        hdr_version=hdr_ver,
        img_type=img_type,
        align_size=effective_align,
        is_lk_candidate=_is_lk_part_name(name),
    )


def _scan_mkimg_parts(data: bytes) -> List[MKIMGPartInfo]:
    parts: List[MKIMGPartInfo] = []
    offset = 0
    idx = 0
    while offset + MKIMG_V1_HEADER_SIZE <= len(data):
        part = _parse_mkimg_header(data, offset, idx)
        if part is None:
            break
        parts.append(part)
        idx += 1
        end_pos = part.payload_offset + part.payload_size
        if end_pos >= len(data):
            break


        next_candidates = []
        if part.align_size:
            next_candidates.append(_align_up(end_pos, part.align_size))
        for align in (16, 32, 64, 512):
            aligned = _align_up(end_pos, align)
            if aligned not in next_candidates:
                next_candidates.append(aligned)

        found_next = None
        for cand in next_candidates:
            if cand + 4 <= len(data) and struct.unpack_from("<I", data, cand)[0] == MKIMG_MAGIC:
                found_next = cand
                break
        if found_next is None:
            break
        offset = found_next
    return parts


def _detect_footers(data: bytes, payload_end: int) -> List[str]:
    footers: List[str] = []
    if len(data) >= 64 and data[-64:-60] == AVB_FOOTER_MAGIC:
        footers.append("AVB_FOOTER (AVBf)")
    tail = data[max(payload_end, len(data) - 4096) :]
    if b"MTK_SEC" in tail or b"CERT1" in tail or b"CERT2" in tail:
        footers.append("MTK_SECURITY_CERT")
    if b"BFBF" in data[:64]:
        footers.append("MTK_BFBF_WRAPPER")
    if payload_end < len(data):
        trailing_size = len(data) - payload_end
        if trailing_size >= 16:
            non_zero = any(b not in (0x00, 0xFF) for b in data[payload_end : min(len(data), payload_end + 512)])
            if non_zero:
                footers.append(f"TRAILING_DATA ({trailing_size} bytes after payload)")
    return footers


def _load_elf(
    file_path: str,
    raw_bytes: bytes,
    sha256: str,
    md5: str,
) -> LoadedBinary:
    stream = io.BytesIO(raw_bytes)
    elf = ELFFile(stream)

    elf_class = elf.elfclass
    image_format = ImageFormat.ELF64 if elf_class == 64 else ImageFormat.ELF32
    endianness = "little" if elf.little_endian else "big"
    machine = str(elf.header["e_machine"])
    entry = int(elf.header["e_entry"])

    segments: List[ELFSegmentInfo] = []
    for seg in elf.iter_segments():
        p_flags = int(seg["p_flags"])
        flag_str = (
            ("R" if p_flags & 4 else "-")
            + ("W" if p_flags & 2 else "-")
            + ("X" if p_flags & 1 else "-")
        )
        segments.append(
            ELFSegmentInfo(
                p_type=str(seg["p_type"]),
                vaddr=int(seg["p_vaddr"]),
                paddr=int(seg["p_paddr"]),
                file_offset=int(seg["p_offset"]),
                filesz=int(seg["p_filesz"]),
                memsz=int(seg["p_memsz"]),
                flags=flag_str,
            )
        )

    sections: List[ELFSectionInfo] = []
    symbols: List[ELFSymbolInfo] = []
    for sec in elf.iter_sections():
        sh_flags = int(sec["sh_flags"])
        sections.append(
            ELFSectionInfo(
                name=sec.name,
                sh_type=str(sec["sh_type"]),
                vaddr=int(sec["sh_addr"]),
                file_offset=int(sec["sh_offset"]),
                size=int(sec["sh_size"]),
                flags=sh_flags,
                is_executable=bool(sh_flags & 0x4),
                is_writable=bool(sh_flags & 0x1),
                is_alloc=bool(sh_flags & 0x2),
            )
        )
        if isinstance(sec, SymbolTableSection):
            for sym in sec.iter_symbols():
                if not sym.name:
                    continue
                val = int(sym["st_value"])
                sym_type = str(sym["st_info"]["type"])
                binding = str(sym["st_info"]["bind"])
                is_thumb = False
                if machine == "EM_ARM" and sym_type == "STT_FUNC" and (val & 1):
                    is_thumb = True
                    val &= ~1
                if val != 0:
                    symbols.append(
                        ELFSymbolInfo(
                            name=sym.name,
                            address=val,
                            size=int(sym["st_size"]),
                            sym_type=sym_type,
                            binding=binding,
                            is_thumb=is_thumb,
                        )
                    )


    load_segs = [s for s in segments if s.p_type == "PT_LOAD" and s.filesz > 0]
    warnings: List[str] = []
    if load_segs:
        min_vaddr = min(s.vaddr for s in load_segs)
        max_end = max(s.vaddr + s.filesz for s in load_segs)
        span = max_end - min_vaddr
        if span <= 64 * 1024 * 1024:
            buf = bytearray(span)
            for s in load_segs:
                rel = s.vaddr - min_vaddr
                chunk = raw_bytes[s.file_offset : s.file_offset + s.filesz]
                buf[rel : rel + len(chunk)] = chunk
            payload = bytes(buf)
            payload_offset = load_segs[0].file_offset
        else:
            warnings.append(
                f"ELF PT_LOAD virtual span ({span:#x} bytes) is unusually large; falling back to first PT_LOAD."
            )
            first = load_segs[0]
            payload = raw_bytes[first.file_offset : first.file_offset + first.filesz]
            payload_offset = first.file_offset
    else:
        payload = raw_bytes
        payload_offset = 0
        warnings.append("ELF file contains no PT_LOAD segments; using raw file bytes.")

    container = ContainerInfo(
        file_path=str(Path(file_path).resolve()),
        file_size=len(raw_bytes),
        sha256=sha256,
        md5=md5,
        image_format=image_format,
        payload_offset=payload_offset,
        payload_size=len(payload),
        elf_machine=machine,
        elf_entry=entry,
        elf_class=elf_class,
        elf_endianness=endianness,
        elf_sections=sections,
        elf_segments=segments,
        elf_symbols=symbols,
        warnings=warnings,
    )
    return LoadedBinary(raw_bytes=raw_bytes, payload=payload, container=container)


def load_lk_binary(file_path: str, part_index: Optional[int] = None) -> LoadedBinary:

    path = Path(file_path)
    if not path.is_file():
        raise FileNotFoundError(f"LK binary not found: {file_path}")

    raw_bytes = path.read_bytes()
    if len(raw_bytes) < 64:
        raise ValueError(f"File too small to be an LK image ({len(raw_bytes)} bytes).")

    sha256 = hashlib.sha256(raw_bytes).hexdigest()
    md5 = hashlib.md5(raw_bytes).hexdigest()


    if raw_bytes[:4] == ELF_MAGIC:
        return _load_elf(str(path), raw_bytes, sha256, md5)


    if struct.unpack_from("<I", raw_bytes, 0)[0] == MKIMG_MAGIC:
        parts = _scan_mkimg_parts(raw_bytes)
        if parts:
            warnings: List[str] = []
            if part_index is not None:
                if part_index < 0 or part_index >= len(parts):
                    raise IndexError(f"part_index {part_index} out of range (0..{len(parts)-1})")
                selected = parts[part_index]
            else:
                lk_cands = [p for p in parts if p.is_lk_candidate]
                selected = lk_cands[0] if lk_cands else parts[0]

            raw_declared_dsize = struct.unpack_from("<I", raw_bytes, selected.header_offset + 4)[0]
            if not selected.is_extended and selected.payload_offset + raw_declared_dsize > len(raw_bytes):
                warnings.append(
                    f"MKIMG declared payload size ({raw_declared_dsize} bytes) exceeds file size; clamped to {selected.payload_size} bytes."
                )

            if len(parts) > 1:
                img_fmt = ImageFormat.MTK_MKIMG_MULTI
            elif selected.is_extended:
                img_fmt = ImageFormat.MTK_MKIMG_V2
            else:
                img_fmt = ImageFormat.MTK_MKIMG_V1

            payload = raw_bytes[selected.payload_offset : selected.payload_offset + selected.payload_size]
            last_end = max(p.payload_offset + p.payload_size for p in parts)
            footers = _detect_footers(raw_bytes, last_end)

            container = ContainerInfo(
                file_path=str(path.resolve()),
                file_size=len(raw_bytes),
                sha256=sha256,
                md5=md5,
                image_format=img_fmt,
                payload_offset=selected.payload_offset,
                payload_size=len(payload),
                selected_part_index=selected.index,
                mkimg_parts=parts,
                footers=footers,
                warnings=warnings,
            )
            return LoadedBinary(raw_bytes=raw_bytes, payload=payload, container=container)


    footers = _detect_footers(raw_bytes, len(raw_bytes))
    container = ContainerInfo(
        file_path=str(path.resolve()),
        file_size=len(raw_bytes),
        sha256=sha256,
        md5=md5,
        image_format=ImageFormat.RAW_BINARY,
        payload_offset=0,
        payload_size=len(raw_bytes),
        footers=footers,
    )
    return LoadedBinary(raw_bytes=raw_bytes, payload=raw_bytes, container=container)
