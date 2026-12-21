from __future__ import annotations

import struct
from typing import Dict, List, Tuple


class Thumb2Builder:
    def __init__(self, base_va: int) -> None:
        self.base_va = base_va
        self.buf = bytearray()
        self.labels: Dict[str, int] = {}
        self.fixups: List[Tuple[int, str, str, int]] = []
        self.literals: List[Tuple[str, int]] = []
        self.lit_labels: Dict[int, str] = {}
        self.label_literals: List[Tuple[str, str]] = []
        self.tail_reloc_label: str | None = None
        self.tail_reloc_base: int = 0

    @property
    def pc(self) -> int:
        return self.base_va + len(self.buf)

    def label(self, name: str) -> None:
        self.labels[name] = self.pc

    def emit16(self, hw: int) -> None:
        self.buf += struct.pack("<H", hw & 0xFFFF)

    def emit32(self, hw1: int, hw2: int) -> None:
        self.buf += struct.pack("<HH", hw1 & 0xFFFF, hw2 & 0xFFFF)

    def align4(self) -> None:
        rem = len(self.buf) & 3
        if rem == 2:
            self.emit16(0xBF00)
        elif rem != 0:
            self.buf += b"\x00" * (4 - rem)

    def push_w(self, mask: int) -> None:
        self.emit32(0xE92D, mask)

    def pop_w(self, mask: int) -> None:
        self.emit32(0xE8BD, mask)

    def push16(self, mask: int, lr: bool = False) -> None:
        self.emit16(0xB400 | (0x100 if lr else 0) | (mask & 0xFF))

    def pop16(self, mask: int, pc: bool = False) -> None:
        self.emit16(0xBC00 | (0x100 if pc else 0) | (mask & 0xFF))

    def movs_imm(self, rd: int, imm8: int) -> None:
        self.emit16(0x2000 | (rd << 8) | (imm8 & 0xFF))

    def adds_imm(self, rd: int, imm8: int) -> None:
        self.emit16(0x3000 | (rd << 8) | (imm8 & 0xFF))

    def subs_imm(self, rd: int, imm8: int) -> None:
        self.emit16(0x3800 | (rd << 8) | (imm8 & 0xFF))

    def cmp_imm(self, rd: int, imm8: int) -> None:
        self.emit16(0x2800 | (rd << 8) | (imm8 & 0xFF))

    def cmp_reg(self, rn: int, rm: int) -> None:
        if rn < 8 and rm < 8:
            self.emit16(0x4280 | (rm << 3) | rn)
        else:
            self.emit16(0x4500 | ((rn & 8) << 4) | (rm << 3) | (rn & 7))

    def mov_reg(self, rd: int, rm: int) -> None:
        self.emit16(0x4600 | ((rd & 8) << 4) | (rm << 3) | (rd & 7))

    def adds_reg(self, rd: int, rn: int, rm: int) -> None:
        self.emit16(0x1800 | (rm << 6) | (rn << 3) | rd)

    def subs_reg(self, rd: int, rn: int, rm: int) -> None:
        self.emit16(0x1A00 | (rm << 6) | (rn << 3) | rd)

    def adds_imm3(self, rd: int, rn: int, imm3: int) -> None:
        self.emit16(0x1C00 | ((imm3 & 7) << 6) | (rn << 3) | rd)

    def subs_imm3(self, rd: int, rn: int, imm3: int) -> None:
        self.emit16(0x1E00 | ((imm3 & 7) << 6) | (rn << 3) | rd)

    def lsls_imm(self, rd: int, rm: int, imm5: int) -> None:
        self.emit16(0x0000 | ((imm5 & 31) << 6) | (rm << 3) | rd)

    def muls(self, rd: int, rm: int) -> None:
        self.emit16(0x4340 | (rm << 3) | rd)

    def eors(self, rd: int, rm: int) -> None:
        self.emit16(0x4040 | (rm << 3) | rd)

    def mvns(self, rd: int, rm: int) -> None:
        self.emit16(0x43C0 | (rm << 3) | rd)

    def add_high(self, rd: int, rm: int) -> None:
        self.emit16(0x4400 | ((rd & 8) << 4) | (rm << 3) | (rd & 7))

    def ldr_imm(self, rt: int, rn: int, off_bytes: int) -> None:
        if rt < 8 and rn < 8 and (off_bytes & 3) == 0 and 0 <= off_bytes <= 124:
            self.emit16(0x6800 | ((off_bytes >> 2) << 6) | (rn << 3) | rt)
        else:
            assert 0 <= off_bytes <= 4095
            self.emit32(0xF8D0 | (rn & 0xF), ((rt & 0xF) << 12) | (off_bytes & 0xFFF))

    def str_imm(self, rt: int, rn: int, off_bytes: int) -> None:
        if rt < 8 and rn < 8 and (off_bytes & 3) == 0 and 0 <= off_bytes <= 124:
            self.emit16(0x6000 | ((off_bytes >> 2) << 6) | (rn << 3) | rt)
        else:
            assert 0 <= off_bytes <= 4095
            self.emit32(0xF8C0 | (rn & 0xF), ((rt & 0xF) << 12) | (off_bytes & 0xFFF))

    def lsrs_imm(self, rd: int, rm: int, imm5: int) -> None:
        if rd < 8 and rm < 8:
            self.emit16(0x0800 | ((imm5 & 31) << 6) | (rm << 3) | rd)
        else:
            imm3 = (imm5 >> 2) & 7
            imm2 = imm5 & 3
            self.emit32(0xEA4F, (imm3 << 12) | ((rd & 0xF) << 8) | (imm2 << 6) | 0x0010 | (rm & 0xF))

    def sub_w_reg(self, rd: int, rn: int, rm: int) -> None:
        self.emit32(0xEBA0 | (rn & 0xF), ((rd & 0xF) << 8) | (rm & 0xF))

    def and_w_reg(self, rd: int, rn: int, rm: int) -> None:
        self.emit32(0xEA00 | (rn & 0xF), ((rd & 0xF) << 8) | (rm & 0xF))

    def orr_w_reg(self, rd: int, rn: int, rm: int) -> None:
        self.emit32(0xEA40 | (rn & 0xF), ((rd & 0xF) << 8) | (rm & 0xF))

    def ldr_sp_imm(self, rt: int, off_bytes: int) -> None:
        assert (off_bytes & 3) == 0 and 0 <= off_bytes <= 1020 and 0 <= rt <= 7
        self.emit16(0x9800 | (rt << 8) | (off_bytes >> 2))

    def str_sp_imm(self, rt: int, off_bytes: int) -> None:
        assert (off_bytes & 3) == 0 and 0 <= off_bytes <= 1020 and 0 <= rt <= 7
        self.emit16(0x9000 | (rt << 8) | (off_bytes >> 2))

    def sub_sp_imm(self, imm: int) -> None:
        assert (imm & 3) == 0 and 0 <= imm <= 508
        self.emit16(0xB080 | (imm >> 2))

    def add_sp_imm(self, imm: int) -> None:
        assert (imm & 3) == 0 and 0 <= imm <= 508
        self.emit16(0xB000 | (imm >> 2))

    def ldrh_reg(self, rt: int, rn: int, rm: int) -> None:
        self.emit16(0x5A00 | (rm << 6) | (rn << 3) | rt)

    def ldrh_imm(self, rt: int, rn: int, off_bytes: int) -> None:
        self.emit32(0xF8B0 | (rn & 0xF), ((rt & 0xF) << 12) | (off_bytes & 0xFFF))

    def ldr_reg(self, rt: int, rn: int, rm: int) -> None:
        self.emit16(0x5800 | (rm << 6) | (rn << 3) | rt)

    def ldrb_reg(self, rt: int, rn: int, rm: int) -> None:
        self.emit16(0x5C00 | (rm << 6) | (rn << 3) | rt)

    def ldrb_imm(self, rt: int, rn: int, off_bytes: int) -> None:
        if rt < 8 and rn < 8 and 0 <= off_bytes <= 31:
            self.emit16(0x7800 | (off_bytes << 6) | (rn << 3) | rt)
        else:
            assert 0 <= off_bytes <= 4095
            self.emit32(0xF890 | (rn & 0xF), ((rt & 0xF) << 12) | (off_bytes & 0xFFF))

    def strh_post2(self, rt: int, rn: int) -> None:
        self.emit32(0xF820 | (rn & 0xF), ((rt & 0xF) << 12) | 0x0B02)

    def movw(self, rd: int, imm16: int) -> None:
        imm4 = (imm16 >> 12) & 0xF
        i = (imm16 >> 11) & 1
        imm3 = (imm16 >> 8) & 7
        imm8 = imm16 & 0xFF
        self.emit32(0xF240 | (i << 10) | imm4, (imm3 << 12) | (rd << 8) | imm8)

    def movt(self, rd: int, imm16: int) -> None:
        imm4 = (imm16 >> 12) & 0xF
        i = (imm16 >> 11) & 1
        imm3 = (imm16 >> 8) & 7
        imm8 = imm16 & 0xFF
        self.emit32(0xF2C0 | (i << 10) | imm4, (imm3 << 12) | (rd << 8) | imm8)

    def mov32(self, rd: int, value: int) -> None:
        val32 = value & 0xFFFFFFFF
        if rd < 8 and val32 <= 0xFF:
            self.movs_imm(rd, val32)
            return
        self.movw(rd, val32 & 0xFFFF)
        if val32 > 0xFFFF:
            self.movt(rd, (val32 >> 16) & 0xFFFF)

    def mov32_label(self, rd: int, target_label: str) -> None:
        off = len(self.buf)
        self.movw(rd, 0)
        self.movt(rd, 0)
        self.fixups.append((off, "mov32", target_label, rd))

    def relocate_tail(self, start_label: str, new_base_va: int) -> None:
        self.tail_reloc_label = start_label
        self.tail_reloc_base = new_base_va

    def str_post4(self, rt: int, rn: int) -> None:
        self.emit32(0xF840 | (rn & 0xF), ((rt & 0xF) << 12) | 0x0B04)

    def str_reg(self, rt: int, rn: int, rm: int) -> None:
        self.emit16(0x5000 | (rm << 6) | (rn << 3) | rt)

    def bic_imm(self, rd: int, rn: int, imm8: int) -> None:
        self.emit32(0xF020 | (rn & 0xF), ((rd & 0xF) << 8) | (imm8 & 0xFF))

    def orr_imm_sh(self, rd: int, rn: int, i: int, imm3: int, imm8: int) -> None:
        self.emit32(0xF040 | (i << 10) | (rn & 0xF), (imm3 << 12) | ((rd & 0xF) << 8) | (imm8 & 0xFF))

    def b_w_label(self, target_label: str) -> None:
        self.fixups.append((len(self.buf), "bw", target_label, 0))
        self.emit32(0xF000, 0x9000)

    def udiv(self, rd: int, rn: int, rm: int) -> None:
        self.emit32(0xFBB0 | (rn & 0xF), 0xF0F0 | ((rd & 0xF) << 8) | (rm & 0xF))

    def mla(self, rd: int, rn: int, rm: int, ra: int) -> None:
        self.emit32(0xFB00 | (rn & 0xF), ((ra & 0xF) << 12) | ((rd & 0xF) << 8) | (rm & 0xF))

    def ldr_lit_u32(self, rd: int, value: int) -> None:
        self.ldr_lit(rd, value)

    def bfi_dup16(self, rd: int) -> None:
        self.emit32(0xF360 | (rd & 0xF), 0x401F | ((rd & 0xF) << 8))

    def ldr_lit(self, rd: int, value: int) -> None:
        assert 0 <= rd <= 7
        val32 = value & 0xFFFFFFFF
        lbl = self.lit_labels.get(val32)
        if lbl is None:
            lbl = f"__lit_{len(self.literals)}"
            self.lit_labels[val32] = lbl
            self.literals.append((lbl, val32))
        self.fixups.append((len(self.buf), "ldr_pc", lbl, rd))
        self.emit16(0x4800 | (rd << 8))

    def ldr_label(self, rd: int, target_label: str) -> None:
        lbl = f"__litlbl_{len(self.label_literals)}"
        self.label_literals.append((lbl, target_label))
        self.fixups.append((len(self.buf), "ldr_pc", lbl, rd))
        self.emit16(0x4800 | (rd << 8))

    def adr_label(self, rd: int, target_label: str) -> None:
        self.fixups.append((len(self.buf), "adr", target_label, rd))
        self.emit16(0xA000 | (rd << 8))

    def bl_abs(self, target_va: int) -> None:
        delta = target_va - (self.pc + 4)
        s = (delta >> 24) & 1
        i1 = (delta >> 23) & 1
        i2 = (delta >> 22) & 1
        j1 = (~(i1 ^ s)) & 1
        j2 = (~(i2 ^ s)) & 1
        imm10 = (delta >> 12) & 0x3FF
        imm11 = (delta >> 1) & 0x7FF
        self.emit32(0xF000 | (s << 10) | imm10, 0xD000 | (j1 << 13) | (j2 << 11) | imm11)

    def bl_label(self, target_label: str) -> None:
        self.fixups.append((len(self.buf), "bl", target_label, 0))
        self.emit32(0xF000, 0xD000)

    def b_label(self, target_label: str) -> None:
        self.fixups.append((len(self.buf), "b16", target_label, 0))
        self.emit16(0xE000)

    def bcc_label(self, cond: int, target_label: str) -> None:
        self.fixups.append((len(self.buf), "bcc", target_label, cond))
        self.emit16(0xD000 | (cond << 8))

    def emit_word(self, val: int) -> None:
        self.buf += struct.pack("<I", val & 0xFFFFFFFF)

    def emit_halfwords(self, vals: List[int]) -> None:
        for v in vals:
            self.buf += struct.pack("<H", v & 0xFFFF)

    def emit_bytes_raw(self, raw: bytes) -> None:
        self.buf += raw

    def emit_literals_here(self) -> None:
        self.align4()
        for lbl, val in self.literals:
            if lbl not in self.labels:
                self.label(lbl)
                self.emit_word(val)

    def finalize(self) -> bytes:
        self.align4()
        for lbl, val in self.literals:
            if lbl not in self.labels:
                self.label(lbl)
                self.emit_word(val)
        for lit_lbl, target_lbl in self.label_literals:
            if target_lbl not in self.labels:
                raise ValueError(f"Unresolved Thumb-2 label literal target: {target_lbl}")
            self.label(lit_lbl)
            self.emit_word(self.labels[target_lbl])

        reloc_start: int | None = None
        if self.tail_reloc_label is not None:
            if self.tail_reloc_label not in self.labels:
                raise ValueError(f"Unresolved tail relocation label: {self.tail_reloc_label}")
            reloc_start = self.labels[self.tail_reloc_label]

        def _label_va(name: str) -> int:
            va = self.labels[name]
            if reloc_start is not None and va >= reloc_start:
                return self.tail_reloc_base + (va - reloc_start)
            return va

        for off, kind, lbl, arg in self.fixups:
            if lbl not in self.labels:
                raise ValueError(f"Unresolved Thumb-2 label: {lbl}")
            ins_va = self.base_va + off
            tgt_va = _label_va(lbl)
            if kind == "ldr_pc":
                aligned_pc = (ins_va + 4) & ~3
                delta = tgt_va - aligned_pc
                if delta < 0 or (delta & 3) != 0 or delta > 1020:
                    raise ValueError(f"LDR PC literal out of range: {delta}")
                struct.pack_into("<H", self.buf, off, 0x4800 | (arg << 8) | (delta >> 2))
            elif kind == "adr":
                aligned_pc = (ins_va + 4) & ~3
                delta = tgt_va - aligned_pc
                if delta < 0 or (delta & 3) != 0 or delta > 1020:
                    raise ValueError(f"ADR target out of range: {delta}")
                struct.pack_into("<H", self.buf, off, 0xA000 | (arg << 8) | (delta >> 2))
            elif kind == "b16":
                delta = tgt_va - (ins_va + 4)
                if delta < -2048 or delta > 2046 or (delta & 1) != 0:
                    raise ValueError(f"B16 out of range: {delta}")
                struct.pack_into("<H", self.buf, off, 0xE000 | ((delta >> 1) & 0x7FF))
            elif kind == "bw":
                delta = tgt_va - (ins_va + 4)
                if delta < -16777216 or delta > 16777214 or (delta & 1) != 0:
                    raise ValueError(f"BW out of range: {delta}")
                s = (delta >> 24) & 1
                i1 = (delta >> 23) & 1
                i2 = (delta >> 22) & 1
                j1 = (~(i1 ^ s)) & 1
                j2 = (~(i2 ^ s)) & 1
                imm10 = (delta >> 12) & 0x3FF
                imm11 = (delta >> 1) & 0x7FF
                struct.pack_into(
                    "<HH",
                    self.buf,
                    off,
                    0xF000 | (s << 10) | imm10,
                    0x9000 | (j1 << 13) | (j2 << 11) | imm11,
                )
            elif kind == "bcc":
                delta = tgt_va - (ins_va + 4)
                if delta < -256 or delta > 254 or (delta & 1) != 0:
                    raise ValueError(f"Bcc out of range: {delta}")
                struct.pack_into("<H", self.buf, off, 0xD000 | (arg << 8) | ((delta >> 1) & 0xFF))
            elif kind == "bl":
                delta = tgt_va - (ins_va + 4)
                s = (delta >> 24) & 1
                i1 = (delta >> 23) & 1
                i2 = (delta >> 22) & 1
                j1 = (~(i1 ^ s)) & 1
                j2 = (~(i2 ^ s)) & 1
                imm10 = (delta >> 12) & 0x3FF
                imm11 = (delta >> 1) & 0x7FF
                struct.pack_into(
                    "<HH",
                    self.buf,
                    off,
                    0xF000 | (s << 10) | imm10,
                    0xD000 | (j1 << 13) | (j2 << 11) | imm11,
                )
            elif kind == "mov32":
                low = tgt_va & 0xFFFF
                high = (tgt_va >> 16) & 0xFFFF
                rd = arg & 0xF
                lo4 = (low >> 12) & 0xF
                loi = (low >> 11) & 1
                lo3 = (low >> 8) & 7
                lo8 = low & 0xFF
                hi4 = (high >> 12) & 0xF
                hii = (high >> 11) & 1
                hi3 = (high >> 8) & 7
                hi8 = high & 0xFF
                struct.pack_into("<HH", self.buf, off, 0xF240 | (loi << 10) | lo4, (lo3 << 12) | (rd << 8) | lo8)
                struct.pack_into("<HH", self.buf, off + 4, 0xF2C0 | (hii << 10) | hi4, (hi3 << 12) | (rd << 8) | hi8)
        return bytes(self.buf)
