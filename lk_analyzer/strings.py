from __future__ import annotations

import re
import struct
from collections import Counter
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .models import StringEntry
from .regions import AddressSpace

_ASCII_RE = re.compile(rb"[\x20-\x7e\t\r\n]{4,}\x00")
_UTF16LE_RE = re.compile(rb"(?:[\x20-\x7e\r\n]\x00){5,}\x00\x00")
_SOC_RE = re.compile(r"\b(mt(?:6[5789]|8[136])[0-9]{2}[a-z]?)\b", re.IGNORECASE)
_PLATFORM_SOC_RE = re.compile(r"\bplatform/(mt(?:6[5789]|8[136])[0-9]{2}[a-z]?)(?:/|\b)", re.IGNORECASE)
_SRC_PATH_RE = re.compile(
    r"\b((?:platform|app|dev|arch|kernel|target|lib|drivers|mediatek)/[A-Za-z0-9_./-]+\.[chS])\b"
)


_TAG_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    (
        "boot_init",
        re.compile(
            r"(bootstrap2|kmain|starting app|platform_early_init|platform_init|target_init|"
            r"apps_init|welcome to lk|\[profile\]|mt_boot|aboot)",
            re.IGNORECASE,
        ),
    ),
    (
        "boot_mode",
        re.compile(
            r"(boot_mode|boot menu|\[boot_menu\]|select boot mode|normal\s+boot|"
            r"meta\s+mode|factory\s+mode|advmeta|atefactory|boot reason|g_boot_mode|"
            r"boot_mode_select|boot_mode_menu)",
            re.IGNORECASE,
        ),
    ),
    (
        "kernel_load",
        re.compile(
            r"(booting linux|boot_linux|mboot_android_load_bootimg|android boot img|"
            r"kernel image|kernel size|ramdisk|atags|fdt|device tree|jump to kernel|"
            r"boot linux kernel|arch_chain_load)",
            re.IGNORECASE,
        ),
    ),
    (
        "recovery_load",
        re.compile(
            r"(recovery|mboot_android_load_recoveryimg|mboot_recovery_load|"
            r"\[recovery\s+mode\]|recovery_detection)",
            re.IGNORECASE,
        ),
    ),
    (
        "fastboot",
        re.compile(
            r"(fastboot|\[fastboot|cmd_flash|cmd_boot|getvar|flash:|erase:|oem )",
            re.IGNORECASE,
        ),
    ),
    (
        "display",
        re.compile(
            r"(mt_disp|disp_drv|mtkfb|lcm|framebuffer|fb_offset|show logo|load_logo|"
            r"video_printf|video_clean|disp_power|disp_update|dsi|dpi|dbi|panel)",
            re.IGNORECASE,
        ),
    ),
    (
        "input",
        re.compile(
            r"(kpd|detect.?key|powerkey|volume_up|volume_down|vol_up|vol_down|"
            r"special keys|keypad|key_read|button)",
            re.IGNORECASE,
        ),
    ),
    (
        "usb",
        re.compile(
            r"(udc_|mt_usb|usb_phy|usb:|gadget|endpoint|ep0|usb host|usb_init)",
            re.IGNORECASE,
        ),
    ),
    (
        "charging_hw",
        re.compile(
            r"(pmic|upmu|battery init|\[battery\]|mt_charger|charger_type|chr_control|"
            r"vbat|battery voltage|charging current|chr_detect|kpoc|power.?off.?charg|"
            r"sc_mod_init|mt63\d\d|bq24|hl7005|fan5405|rt946)",
            re.IGNORECASE,
        ),
    ),
    (
        "charging_ui",
        re.compile(
            r"(low.?battery|show.?charg|charging.?logo|battery.?logo|show.?low.?bat|"
            r"charging.?icon|show_boot_logo|boot_logo)",
            re.IGNORECASE,
        ),
    ),
    (
        "security",
        re.compile(
            r"(sec_boot|sec_img_verify|avb|verified.?boot|dm-verity|unlock|lock state|efuse)",
            re.IGNORECASE,
        ),
    ),
    (
        "storage",
        re.compile(
            r"(emmc|mmc|ufs|nand|part_get|partition|gpt|msdc|blkdev|bdev)",
            re.IGNORECASE,
        ),
    ),
]


def _tag_string(text: str) -> List[str]:
    tags: List[str] = []
    for tag, pat in _TAG_PATTERNS:
        if pat.search(text):
            tags.append(tag)
    return tags


class StringIndex:


    def __init__(self, entries: List[StringEntry]) -> None:
        self.entries = entries
        self.by_vaddr: Dict[int, StringEntry] = {e.vaddr: e for e in entries}

        self._sorted_starts: List[int] = sorted(self.by_vaddr.keys())

    def lookup(self, vaddr: int) -> Optional[StringEntry]:
        exact = self.by_vaddr.get(vaddr)
        if exact is not None:
            return exact

        import bisect

        idx = bisect.bisect_right(self._sorted_starts, vaddr) - 1
        if idx >= 0:
            start = self._sorted_starts[idx]
            entry = self.by_vaddr[start]
            byte_len = len(entry.value) * (2 if entry.encoding == "utf-16le" else 1)
            if start < vaddr < start + byte_len:
                return entry
        return None


def _extract_fdt_root_soc_hints(file_path: str) -> List[str]:
    counts: Counter[str] = Counter()
    try:
        raw = Path(file_path).read_bytes()
    except OSError:
        return []
    pos = 0
    while pos + 0x200 <= len(raw):
        magic = struct.unpack_from("<I", raw, pos)[0]
        if magic != 0x58881688:
            break
        dsize = struct.unpack_from("<I", raw, pos + 4)[0]
        data_off = pos + 0x200
        if data_off + dsize > len(raw):
            break
        if dsize >= 40 and raw[data_off : data_off + 4] == b"\xd0\x0d\xfe\xed":
            try:
                _total, off_struct, off_strings, _rsv, _ver, _lc, _cpu, _sz_str, sz_st = struct.unpack_from(
                    ">9I", raw, data_off + 4
                )
                p = data_off + off_struct
                end = min(data_off + dsize, p + sz_st)
                str_base = data_off + off_strings
                depth = 0
                while p + 4 <= end:
                    tok = struct.unpack_from(">I", raw, p)[0]
                    p += 4
                    if tok == 1:
                        ne = raw.find(b"\x00", p, end)
                        if ne < 0:
                            break
                        p = (ne + 4) & ~3
                        depth += 1
                    elif tok == 2:
                        depth -= 1
                        if depth <= 0:
                            break
                    elif tok == 3:
                        if p + 8 > end:
                            break
                        plen, nameoff = struct.unpack_from(">II", raw, p)
                        p += 8
                        pe = raw.find(b"\x00", str_base + nameoff, data_off + dsize)
                        if pe < 0 or p + plen > data_off + dsize:
                            break
                        pname = raw[str_base + nameoff : pe].decode("ascii", errors="ignore").lower()
                        pval = raw[p : p + plen]
                        p = (p + plen + 3) & ~3
                        if depth == 1 and pname in ("model", "compatible"):
                            text = pval.decode("ascii", errors="ignore")
                            for sm in _SOC_RE.finditer(text):
                                counts[sm.group(1).upper()] += 1
                    elif tok == 9:
                        break
            except struct.error:
                pass
        pos = data_off + ((dsize + 0x0F) & ~0x0F)
    return [soc for soc, _cnt in sorted(counts.items(), key=lambda kv: (-kv[1], len(kv[0]), kv[0]))]


def extract_strings(
    addr_space: AddressSpace,
    min_ascii_len: int = 4,
) -> Tuple[List[StringEntry], StringIndex, List[str], List[str]]:

    payload = addr_space.payload
    entries: List[StringEntry] = []
    covered_spans: List[Tuple[int, int]] = []
    soc_counts: Counter[str] = Counter()
    platform_soc_counts: Counter[str] = Counter()
    src_set = set()

    for m in _ASCII_RE.finditer(payload):
        raw = m.group()[:-1]
        text = raw.decode("ascii", errors="ignore").strip("\r\n")
        if len(text) < min_ascii_len:
            continue

        if not any(c.isalnum() for c in text):
            continue

        printable_non_ws = sum(1 for c in text if 0x20 <= ord(c) <= 0x7E)
        if printable_non_ws < max(3, int(len(text) * 0.7)):
            continue
        poff = m.start()
        vaddr = addr_space.payload_offset_to_va(poff)
        foff = addr_space.va_to_file_offset(vaddr)
        if foff is None:
            foff = addr_space.container.payload_offset + poff
        tags = _tag_string(text)
        entries.append(
            StringEntry(
                vaddr=vaddr,
                file_offset=foff,
                value=text,
                encoding="ascii",
                tags=tags,
            )
        )
        covered_spans.append((poff, m.end()))

        for sm in _SOC_RE.finditer(text):
            soc_counts[sm.group(1).upper()] += 1
        for psm in _PLATFORM_SOC_RE.finditer(text):
            platform_soc_counts[psm.group(1).upper()] += 1
        for pm in _SRC_PATH_RE.finditer(text):
            src_set.add(pm.group(1))


    ascii_starts = {s for s, _e in covered_spans}
    for m in _UTF16LE_RE.finditer(payload):
        poff = m.start()
        if poff in ascii_starts:
            continue
        try:
            text = m.group()[:-2].decode("utf-16le")
        except UnicodeDecodeError:
            continue
        if len(text) < 5:
            continue
        vaddr = addr_space.payload_offset_to_va(poff)
        foff = addr_space.va_to_file_offset(vaddr)
        if foff is None:
            foff = addr_space.container.payload_offset + poff
        entries.append(
            StringEntry(
                vaddr=vaddr,
                file_offset=foff,
                value=text,
                encoding="utf-16le",
                tags=_tag_string(text),
            )
        )

    dtb_socs = _extract_fdt_root_soc_hints(addr_space.container.file_path)
    platform_socs = [
        soc for soc, _cnt in sorted(platform_soc_counts.items(), key=lambda kv: (-kv[1], len(kv[0]), kv[0]))
    ]
    freq_socs = [
        soc for soc, _cnt in sorted(soc_counts.items(), key=lambda kv: (-kv[1], len(kv[0]), kv[0]))
    ]
    ranked_socs: List[str] = []
    for soc in dtb_socs + platform_socs + freq_socs:
        if soc not in ranked_socs:
            ranked_socs.append(soc)

    entries.sort(key=lambda e: e.vaddr)
    index = StringIndex(entries)
    return entries, index, ranked_socs, sorted(src_set)
