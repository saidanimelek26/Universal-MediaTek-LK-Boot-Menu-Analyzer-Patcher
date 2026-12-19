from __future__ import annotations

import struct
from typing import Iterator, List, Optional, Tuple

import capstone

from .models import (
    ArchDetectionResult,
    Architecture,
    ConfidenceLevel,
    ContainerInfo,
    Evidence,
    ImageFormat,
    InstructionSet,
)


def _is_arm32_vector_word(word: int) -> bool:


    if (word & 0xFF000000) == 0xEA000000:
        return True

    if (word & 0xFF7FF000) == 0xE51FF000:
        return True

    if word in (0xE1A00000, 0xE320F000):
        return True
    return False


def _is_arm64_entry_word(word: int) -> bool:


    if (word & 0xFC000000) == 0x14000000:
        return True

    if (word & 0xFFF00000) in (0xD5300000, 0xD5100000):
        return True

    if (word & 0x1F000000) == 0x10000000:
        return True

    if word == 0xD503201F:
        return True
    return False


def _sample_windows(payload: bytes, max_windows: int = 8, window_size: int = 2048) -> List[bytes]:
    n = len(payload)
    if n <= window_size:
        return [payload]

    code_limit = max(window_size, int(n * 0.65))
    step = max(window_size, code_limit // max_windows)
    windows: List[bytes] = []
    for off in range(0, min(code_limit, n - 64), step):
        windows.append(payload[off : min(n, off + window_size)])
        if len(windows) >= max_windows:
            break
    return windows


def _score_arm32_arm(windows: List[bytes]) -> Tuple[float, int, int]:
    cs = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    total_slots = 0
    valid_ins = 0
    prologues = 0
    bl_blx = 0
    for w in windows:
        usable = len(w) - (len(w) % 4)
        total_slots += usable // 4
        for _addr, _size, mnem, op in cs.disasm_lite(w[:usable], 0):
            valid_ins += 1
            if mnem in ("push", "stmdb") and "lr" in op:
                prologues += 1
            elif mnem in ("bl", "blx"):
                bl_blx += 1
    density = valid_ins / max(1, total_slots)
    score = density * 0.4 + min(1.0, prologues / 20.0) * 0.35 + min(1.0, bl_blx / 40.0) * 0.25
    return score, prologues, bl_blx


def _score_arm32_thumb(windows: List[bytes]) -> Tuple[float, int, int]:
    cs = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
    total_bytes = 0
    covered_bytes = 0
    prologues = 0
    bl_blx = 0
    for w in windows:
        usable = len(w) - (len(w) % 2)
        total_bytes += usable
        for _addr, size, mnem, op in cs.disasm_lite(w[:usable], 0):
            covered_bytes += size
            if mnem in ("push", "push.w", "stmdb") and "lr" in op:
                prologues += 1
            elif mnem in ("bl", "blx"):
                bl_blx += 1
    density = covered_bytes / max(1, total_bytes)
    score = density * 0.35 + min(1.0, prologues / 30.0) * 0.40 + min(1.0, bl_blx / 50.0) * 0.25
    return score, prologues, bl_blx


def _score_arm64(windows: List[bytes]) -> Tuple[float, int, int, int]:
    cs = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    total_slots = 0
    valid_ins = 0
    prologues = 0
    rets = 0
    calls = 0
    for w in windows:
        usable = len(w) - (len(w) % 4)
        total_slots += usable // 4
        for _addr, _size, mnem, op in cs.disasm_lite(w[:usable], 0):
            valid_ins += 1
            if mnem == "stp" and "x29" in op and "x30" in op:
                prologues += 1
            elif mnem == "ret":
                rets += 1
            elif mnem == "bl":
                calls += 1
    density = valid_ins / max(1, total_slots)
    score = (
        density * 0.30
        + min(1.0, prologues / 20.0) * 0.35
        + min(1.0, rets / 20.0) * 0.20
        + min(1.0, calls / 40.0) * 0.15
    )
    return score, prologues, rets, calls


def detect_architecture(payload: bytes, container: ContainerInfo) -> ArchDetectionResult:

    evidence: List[Evidence] = []


    if container.image_format in (ImageFormat.ELF32, ImageFormat.ELF64):
        if container.elf_machine == "EM_AARCH64":
            evidence.append(
                Evidence(
                    source="elf_header",
                    detail=f"ELF64 machine={container.elf_machine}, entry=0x{(container.elf_entry or 0):x}",
                    address=container.elf_entry,
                    weight=1.0,
                )
            )
            return ArchDetectionResult(
                architecture=Architecture.ARM64,
                instruction_set=InstructionSet.AARCH64,
                confidence=ConfidenceLevel.CONFIRMED,
                endianness=container.elf_endianness,
                arm64_instruction_score=1.0,
                evidence=evidence,
            )
        if container.elf_machine == "EM_ARM":
            thumb_syms = sum(1 for s in container.elf_symbols if s.is_thumb)
            arm_syms = sum(
                1 for s in container.elf_symbols if s.sym_type == "STT_FUNC" and not s.is_thumb
            )
            windows = _sample_windows(payload)
            arm_score, arm_p, _ = _score_arm32_arm(windows)
            thumb_score, thumb_p, _ = _score_arm32_thumb(windows)

            if thumb_syms > 0 and arm_syms > 0:
                isa = InstructionSet.ARM_THUMB_MIXED
            elif thumb_syms > 0 or (thumb_p >= 10 and arm_p >= 2):
                isa = InstructionSet.ARM_THUMB_MIXED
            elif thumb_p > arm_p * 2:
                isa = InstructionSet.THUMB
            else:
                isa = InstructionSet.ARM

            evidence.append(
                Evidence(
                    source="elf_header",
                    detail=(
                        f"ELF32 machine=EM_ARM (thumb_syms={thumb_syms}, arm_syms={arm_syms}, "
                        f"sampled thumb_prologues={thumb_p}, arm_prologues={arm_p})"
                    ),
                    address=container.elf_entry,
                    weight=1.0,
                )
            )
            return ArchDetectionResult(
                architecture=Architecture.ARM32,
                instruction_set=isa,
                confidence=ConfidenceLevel.CONFIRMED,
                endianness=container.elf_endianness,
                arm_instruction_score=arm_score,
                thumb_instruction_score=thumb_score,
                evidence=evidence,
            )


    has_arm32_vec = False
    vec_hits = 0
    if len(payload) >= 32:
        words = struct.unpack_from("<8I", payload, 0)
        vec_hits = sum(1 for w in words if _is_arm32_vector_word(w))
        if vec_hits >= 6:
            has_arm32_vec = True
            evidence.append(
                Evidence(
                    source="vector_table",
                    detail=f"ARM32 exception vector table at offset 0x0 ({vec_hits}/8 vector entries valid)",
                    address=0,
                    weight=1.0,
                )
            )


    has_arm64_entry = False
    if len(payload) >= 32 and not has_arm32_vec:
        w0 = struct.unpack_from("<I", payload, 0)[0]
        if _is_arm64_entry_word(w0):
            cs64 = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
            first_ins = list(cs64.disasm_lite(payload[:64], 0))
            if len(first_ins) >= 6:
                has_arm64_entry = True
                evidence.append(
                    Evidence(
                        source="entry_signature",
                        detail=f"AArch64 entry instructions at offset 0x0 ({first_ins[0][2]} {first_ins[0][3]})",
                        address=0,
                        weight=0.85,
                    )
                )

    windows = _sample_windows(payload)
    arm_score, arm_prologues, arm_calls = _score_arm32_arm(windows)
    thumb_score, thumb_prologues, thumb_calls = _score_arm32_thumb(windows)
    arm64_score, arm64_prologues, arm64_rets, arm64_calls = _score_arm64(windows)


    has_startup_blx = False
    if has_arm32_vec and len(payload) >= 0x160:
        cs_arm = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
        for _a, _sz, mnem, _op in cs_arm.disasm_lite(payload[:0x160], 0):
            if mnem == "blx":
                has_startup_blx = True
                break


    arm32_combined = max(arm_score, thumb_score) + (0.45 if has_arm32_vec else 0.0)
    arm64_combined = arm64_score + (0.25 if has_arm64_entry else 0.0)

    if has_arm32_vec or (arm32_combined > arm64_combined + 0.12 and (arm_prologues + thumb_prologues) >= 3):
        if has_arm32_vec and (thumb_prologues >= 5 or has_startup_blx):
            isa = InstructionSet.ARM_THUMB_MIXED
        elif thumb_prologues >= 5 and arm_prologues >= 3:
            isa = InstructionSet.ARM_THUMB_MIXED
        elif thumb_prologues > arm_prologues * 2 and not has_arm32_vec:
            isa = InstructionSet.THUMB
        else:
            isa = InstructionSet.ARM

        evidence.append(
            Evidence(
                source="isa_sampling",
                detail=(
                    f"ARM score={arm_score:.2f} (prologues={arm_prologues}, calls={arm_calls}); "
                    f"Thumb score={thumb_score:.2f} (prologues={thumb_prologues}, calls={thumb_calls}); "
                    f"AArch64 score={arm64_score:.2f} (prologues={arm64_prologues}, rets={arm64_rets})"
                ),
                weight=0.8,
            )
        )
        conf = ConfidenceLevel.CONFIRMED if has_arm32_vec else ConfidenceLevel.INFERRED
        return ArchDetectionResult(
            architecture=Architecture.ARM32,
            instruction_set=isa,
            confidence=conf,
            has_vector_table=has_arm32_vec,
            vector_table_offset=0 if has_arm32_vec else None,
            arm_instruction_score=arm_score,
            thumb_instruction_score=thumb_score,
            arm64_instruction_score=arm64_score,
            evidence=evidence,
        )

    if arm64_combined > arm32_combined + 0.05 and (arm64_prologues >= 3 or arm64_rets >= 3 or has_arm64_entry):
        evidence.append(
            Evidence(
                source="isa_sampling",
                detail=(
                    f"AArch64 score={arm64_score:.2f} (stp_fp_lr={arm64_prologues}, ret={arm64_rets}, bl={arm64_calls}); "
                    f"ARM32 max={max(arm_score, thumb_score):.2f}"
                ),
                weight=0.85,
            )
        )
        conf = (
            ConfidenceLevel.CONFIRMED
            if (has_arm64_entry and arm64_prologues >= 5 and arm64_rets >= 5)
            else ConfidenceLevel.INFERRED
        )
        return ArchDetectionResult(
            architecture=Architecture.ARM64,
            instruction_set=InstructionSet.AARCH64,
            confidence=conf,
            has_vector_table=has_arm64_entry,
            vector_table_offset=0 if has_arm64_entry else None,
            arm_instruction_score=arm_score,
            thumb_instruction_score=thumb_score,
            arm64_instruction_score=arm64_score,
            evidence=evidence,
        )

    evidence.append(
        Evidence(
            source="isa_sampling",
            detail=(
                f"Inconclusive ISA scores (ARM={arm_score:.2f}, Thumb={thumb_score:.2f}, AArch64={arm64_score:.2f})"
            ),
            weight=0.2,
        )
    )
    return ArchDetectionResult(
        architecture=Architecture.UNKNOWN,
        instruction_set=InstructionSet.UNKNOWN,
        confidence=ConfidenceLevel.UNKNOWN,
        arm_instruction_score=arm_score,
        thumb_instruction_score=thumb_score,
        arm64_instruction_score=arm64_score,
        evidence=evidence,
    )


class DisassemblerBackend:


    def __init__(self, architecture: Architecture, endianness: str = "little") -> None:
        self.architecture = architecture
        endian_flag = capstone.CS_MODE_LITTLE_ENDIAN if endianness == "little" else capstone.CS_MODE_BIG_ENDIAN

        self._cs_arm = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM | endian_flag)
        self._cs_arm.detail = True
        self._cs_arm_lite = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM | endian_flag)

        self._cs_thumb = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB | endian_flag)
        self._cs_thumb.detail = True
        self._cs_thumb_lite = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB | endian_flag)

        self._cs_arm64 = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM | endian_flag)
        self._cs_arm64.detail = True
        self._cs_arm64_lite = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM | endian_flag)

    def get_cs(self, isa: InstructionSet, detail: bool = True) -> capstone.Cs:
        if self.architecture == Architecture.ARM64 or isa == InstructionSet.AARCH64:
            return self._cs_arm64 if detail else self._cs_arm64_lite
        if isa == InstructionSet.THUMB:
            return self._cs_thumb if detail else self._cs_thumb_lite
        return self._cs_arm if detail else self._cs_arm_lite

    def disasm_range(
        self,
        code: bytes,
        start_addr: int,
        isa: InstructionSet,
        detail: bool = True,
        count: int = 0,
    ) -> List[capstone.CsInsn]:
        cs = self.get_cs(isa, detail=detail)
        return list(cs.disasm(code, start_addr, count=count))

    def disasm_lite(
        self,
        code: bytes,
        start_addr: int,
        isa: InstructionSet,
        count: int = 0,
    ) -> Iterator[Tuple[int, int, str, str]]:
        cs = self.get_cs(isa, detail=False)
        return cs.disasm_lite(code, start_addr, count=count)

    def is_valid_function_prologue(self, code: bytes, addr: int, isa: InstructionSet) -> bool:

        if len(code) < 4:
            return False
        insns = list(self.disasm_lite(code[:12], addr, isa, count=3))
        if not insns:
            return False
        _, _, mnem0, op0 = insns[0]

        if self.architecture == Architecture.ARM64 or isa == InstructionSet.AARCH64:
            if mnem0 in ("stp", "sub") and "sp" in op0:
                return True
            if mnem0 in ("b", "adrp", "adr", "mov", "movz", "mrs", "cbz", "cbnz", "ldr"):
                return len(insns) >= 2
            return False


        if mnem0 in ("push", "push.w", "stmdb", "stmfd"):
            return True
        if mnem0 in ("sub", "sub.w") and op0.startswith("sp"):
            return True
        if mnem0 in ("mov", "movs", "ldr", "ldr.w", "adr", "adr.w", "b", "b.w", "cmp", "cbz", "cbnz", "bx"):
            return len(insns) >= 2
        return False
