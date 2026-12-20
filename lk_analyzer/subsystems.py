from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass
from typing import Dict, List, Optional, Set, Tuple

from .models import (
    AppDescriptorInfo,
    BaseAddressResult,
    BootFlowStep,
    ConfidenceLevel,
    Evidence,
    FunctionInfo,
    SubsystemCategory,
    SubsystemFinding,
    XRef,
    XRefType,
)
from .strings import StringIndex


_SELF_FUNC_PATTERNS = [
    re.compile(r"^\[([a-z][a-z0-9]*(?:_[a-z0-9]+)+)\]"),
    re.compile(r"^([a-z][a-z0-9]*(?:_[a-z0-9]+)+)\(\)"),
    re.compile(r"^([a-z][a-z0-9]*(?:_[a-z0-9]+)+)\s*[:,(]"),
    re.compile(r"^USB:\s*([a-z][a-z0-9]*(?:_[a-z0-9]+)+)\b"),
    re.compile(r"^\[(?:wwy|mtkfb|disp|pmic|bat|lk)\]\s+([a-z][a-z0-9]*(?:_[a-z0-9]+)+)\b", re.IGNORECASE),
]

_NON_FUNC_TOKENS = {
    "boot_mode",
    "power_off",
    "normal_boot",
    "fastboot_mode",
    "recovery_mode",
    "meta_mode",
    "factory_mode",
    "line_no",
    "fb_offset_logo",
    "part_name",
}

_PROFILE_RE = re.compile(r"\[PROFILE\]\s*-*\s*([A-Za-z0-9_ ]+?)\s+takes\s+%d\s*ms", re.IGNORECASE)


@dataclass
class _RoleRule:
    role: str
    category: SubsystemCategory
    description: str
    exact_names: Tuple[str, ...]
    strong_patterns: Tuple[re.Pattern[str], ...]
    weak_patterns: Tuple[re.Pattern[str], ...]
    anti_patterns: Tuple[re.Pattern[str], ...] = ()
    prefer_single_ref: bool = False


_ROLE_RULES: List[_RoleRule] = [
    _RoleRule(
        role="apps_init",
        category=SubsystemCategory.BOOT_INIT,
        description="LK application launcher initializing APP_START descriptors",
        exact_names=("apps_init",),
        strong_patterns=(re.compile(r"starting app %s", re.IGNORECASE),),
        weak_patterns=(re.compile(r"apps_init", re.IGNORECASE),),
    ),
    _RoleRule(
        role="platform_init",
        category=SubsystemCategory.BOOT_INIT,
        description="MediaTek platform hardware initialization (PMIC, display, battery, logo, storage)",
        exact_names=("platform_init",),
        strong_patterns=(
            re.compile(r"\[PROFILE\]\s*-+.*(?:pmic|battery|logo|disp|nand|mmc|msdc).*takes", re.IGNORECASE),
            re.compile(r"platform_init", re.IGNORECASE),
        ),
        weak_patterns=(re.compile(r"\[PROFILE\]", re.IGNORECASE),),
    ),
    _RoleRule(
        role="platform_early_init",
        category=SubsystemCategory.BOOT_INIT,
        description="Early platform initialization (UART, timers, watchdog, clocks)",
        exact_names=("platform_early_init",),
        strong_patterns=(re.compile(r"platform_early_init", re.IGNORECASE),),
        weak_patterns=(re.compile(r"early_init|uart_init|wdt_init", re.IGNORECASE),),
    ),
    _RoleRule(
        role="boot_mode_select",
        category=SubsystemCategory.BOOT_MODE,
        description="Primary MediaTek LK boot-mode selection logic (Normal/Recovery/Fastboot/Meta/Factory)",
        exact_names=("boot_mode_select",),
        strong_patterns=(
            re.compile(r"Check\s+boot\s+menu", re.IGNORECASE),
            re.compile(r"boot_mode_select", re.IGNORECASE),
            re.compile(r"FASTBOOT mode|RECOVERY mode|META mode", re.IGNORECASE),
        ),
        weak_patterns=(
            re.compile(r"boot_mode\s*=", re.IGNORECASE),
            re.compile(r"Wait \d+ms for special keys", re.IGNORECASE),
        ),
    ),
    _RoleRule(
        role="boot_mode_menu_select",
        category=SubsystemCategory.BOOT_MODE,
        description="Built-in interactive LK boot menu (Volume Up/Down selection for Recovery/Fastboot/Normal)",
        exact_names=("boot_mode_menu_select",),
        strong_patterns=(
            re.compile(r"\[BOOT_MENU\]", re.IGNORECASE),
            re.compile(r"Select Boot Mode", re.IGNORECASE),
            re.compile(r"VOLUME_UP to select", re.IGNORECASE),
            re.compile(r"\[Fastboot\s+Mode\]", re.IGNORECASE),
            re.compile(r"\[Recovery\s+Mode\]", re.IGNORECASE),
        ),
        weak_patterns=(re.compile(r"\[Normal\s+Boot\]", re.IGNORECASE),),
        anti_patterns=(
            re.compile(r"fastboot_init\(\)|getvar:|version-preloader|max-download-size|flashing unlock", re.IGNORECASE),
        ),
    ),
    _RoleRule(
        role="boot_linux_from_storage",
        category=SubsystemCategory.KERNEL_LOAD,
        description="Loads Android boot.img (kernel + ramdisk) from storage partition",
        exact_names=("boot_linux_from_storage", "mboot_android_load_bootimg_hdr", "mboot_android_load_bootimg"),
        strong_patterns=(
            re.compile(r"Android Boot IMG Hdr", re.IGNORECASE),
            re.compile(r"mboot_android_load_bootimg", re.IGNORECASE),
            re.compile(r"boot_linux_from_storage", re.IGNORECASE),
        ),
        weak_patterns=(
            re.compile(r"kernel image|kernel mem offset|page count of kernel", re.IGNORECASE),
        ),
        anti_patterns=(re.compile(r"Recovery IMG Hdr|load_recoveryimg", re.IGNORECASE),),
    ),
    _RoleRule(
        role="boot_linux",
        category=SubsystemCategory.KERNEL_LOAD,
        description="Final Linux kernel handoff (ATAGS/FDT setup and jump to kernel entry)",
        exact_names=("boot_linux", "boot_linux_fdt"),
        strong_patterns=(
            re.compile(r"booting linux @ %p", re.IGNORECASE),
            re.compile(r"jump to kernel|boot_linux_fdt", re.IGNORECASE),
        ),
        weak_patterns=(re.compile(r"ramdisk @ %p|cmdline|atags", re.IGNORECASE),),
    ),
    _RoleRule(
        role="recovery_load",
        category=SubsystemCategory.RECOVERY_LOAD,
        description="Loads Android recovery image header and payload",
        exact_names=("mboot_android_load_recoveryimg_hdr", "mboot_android_load_recoveryimg", "recovery_detection"),
        strong_patterns=(
            re.compile(r"mboot_android_load_recoveryimg", re.IGNORECASE),
            re.compile(r"Android Recovery IMG Hdr", re.IGNORECASE),
            re.compile(r"Recovery image header", re.IGNORECASE),
        ),
        weak_patterns=(re.compile(r"recovery_detection|recovery_check_command", re.IGNORECASE),),
    ),
    _RoleRule(
        role="fastboot_init",
        category=SubsystemCategory.FASTBOOT,
        description="Fastboot protocol initialization and command registration",
        exact_names=("fastboot_init", "fastboot_mode"),
        strong_patterns=(
            re.compile(r"fastboot_init", re.IGNORECASE),
            re.compile(r"\[FASTBOOT\]\s*reboot|fastboot:", re.IGNORECASE),
        ),
        weak_patterns=(
            re.compile(r"FASTBOOT|getvar|flash:|erase:", re.IGNORECASE),
        ),
        anti_patterns=(re.compile(r"\[Fastboot\s+Mode\]", re.IGNORECASE),),
    ),
    _RoleRule(
        role="mt_disp_init",
        category=SubsystemCategory.DISPLAY,
        description="MediaTek display subsystem and LCM driver initialization",
        exact_names=("mt_disp_init", "disp_init", "DISP_Init", "mtkfb_init"),
        strong_patterns=(
            re.compile(r"mt_disp_drv\.c", re.IGNORECASE),
            re.compile(r"LCM resolution:|LCM TYPE:|LCM INTERFACE:", re.IGNORECASE),
            re.compile(r"mt_disp_init|disp_drv_init", re.IGNORECASE),
        ),
        weak_patterns=(
            re.compile(r"disp_drv\.c|mtkfb|lcm_params", re.IGNORECASE),
        ),
    ),
    _RoleRule(
        role="mt_disp_power_update",
        category=SubsystemCategory.DISPLAY,
        description="Display power control, framebuffer addressing, and screen refresh/update",
        exact_names=("mt_disp_power", "mt_disp_update", "mt_disp_adjusting_hardware_addr", "DISP_PowerEnable"),
        strong_patterns=(
            re.compile(r"DISP_PowerEnable", re.IGNORECASE),
            re.compile(r"mt_disp_adjusting_hardware_addr", re.IGNORECASE),
            re.compile(r"mt_disp_update|mt_disp_power", re.IGNORECASE),
        ),
        weak_patterns=(re.compile(r"fb_offset_logo|hardware address =", re.IGNORECASE),),
    ),
    _RoleRule(
        role="kpd_init",
        category=SubsystemCategory.INPUT,
        description="Keypad controller and PMIC keypad clock initialization",
        exact_names=("kpd_init", "mtk_kpd_init"),
        strong_patterns=(
            re.compile(r"kpd (?:write|read|register|disable_PMIC_kpd_clock)", re.IGNORECASE),
            re.compile(r"mtk_kpd_init|kpd_init", re.IGNORECASE),
        ),
        weak_patterns=(re.compile(r"keypad", re.IGNORECASE),),
    ),
    _RoleRule(
        role="key_detect",
        category=SubsystemCategory.INPUT,
        description="Hardware button detection (Power / Volume Up / Volume Down)",
        exact_names=("mtk_detect_key", "pmic_detect_powerkey", "mtk_detect_pmic_just_rst"),
        strong_patterns=(
            re.compile(r"\[pmic_detect_powerkey\]", re.IGNORECASE),
            re.compile(r"key %d is pressed", re.IGNORECASE),
            re.compile(r"power key is pressed", re.IGNORECASE),
            re.compile(r"pmic_detect_homekey", re.IGNORECASE),
            re.compile(r"Detect key|mtk_detect_key", re.IGNORECASE),
        ),
        weak_patterns=(re.compile(r"special keys|powerkey", re.IGNORECASE),),
    ),
    _RoleRule(
        role="usb_udc_init",
        category=SubsystemCategory.USB,
        description="USB Device Controller (UDC) and USB PHY initialization/startup",
        exact_names=("udc_init", "udc_start", "mt_usb_phy_init", "mt_usb_phy_calibraion"),
        strong_patterns=(
            re.compile(r"udc_start\(\)|udc cannot start before init", re.IGNORECASE),
            re.compile(r"USB:\s*udc_stall_ep", re.IGNORECASE),
            re.compile(r"mt_usb_phy_", re.IGNORECASE),
        ),
        weak_patterns=(re.compile(r"udc has no gadget|udc_init", re.IGNORECASE),),
    ),
    _RoleRule(
        role="pmic_init",
        category=SubsystemCategory.CHARGING_HW,
        description="PMIC hardware initialization routine (power rails, charger PMIC bringup)",
        exact_names=("pmic_init", "pmic6329_init", "pmic6320_init", "pmic6323_init", "pmic6328_init", "pmic6357_init", "pmic6358_init"),
        strong_patterns=(
            re.compile(r"pmic\d*_init", re.IGNORECASE),
            re.compile(r"\[PMIC\]\s*.*init", re.IGNORECASE),
        ),
        weak_patterns=(re.compile(r"pmic63\d\d|mt63\d\d", re.IGNORECASE),),
        anti_patterns=(re.compile(r"\[PROFILE\]|\[pmic_(?:read|config)_interface\]", re.IGNORECASE),),
    ),
    _RoleRule(
        role="pmic_io_interface",
        category=SubsystemCategory.CHARGING_HW,
        description="PMIC register read/write wrapper interface (pmic_read_interface / pmic_config_interface)",
        exact_names=("pmic_read_interface", "pmic_config_interface", "upmu_set_reg_value", "pwrap_read"),
        strong_patterns=(
            re.compile(r"\[pmic_(?:read|config)_interface\]", re.IGNORECASE),
            re.compile(r"pmic_wrap (?:read|write)", re.IGNORECASE),
        ),
        weak_patterns=(re.compile(r"pmic_wrap|upmu_", re.IGNORECASE),),
        anti_patterns=(re.compile(r"\[PROFILE\]", re.IGNORECASE),),
    ),
    _RoleRule(
        role="battery_init",
        category=SubsystemCategory.CHARGING_HW,
        description="Battery sensing, voltage threshold (CLV) check, and battery subsystem init",
        exact_names=("mt65xx_bat_init", "mt_battery_init", "battery_init"),
        strong_patterns=(
            re.compile(r"battery voltage\(%dmV\)", re.IGNORECASE),
            re.compile(r"\[BATTERY\]\s*sc_mod_init", re.IGNORECASE),
            re.compile(r"mt65xx_bat_init|mt_battery_init", re.IGNORECASE),
        ),
        weak_patterns=(re.compile(r"\[BATTERY\]", re.IGNORECASE),),
        anti_patterns=(re.compile(r"\[PROFILE\]", re.IGNORECASE),),
    ),
    _RoleRule(
        role="charger_detect",
        category=SubsystemCategory.CHARGING_HW,
        description="USB/AC charger type detection (Standard Charger / Charging Host / USB Host)",
        exact_names=("mt_charger_type_detection", "hw_charger_type_detection"),
        strong_patterns=(
            re.compile(r"mt_charger_type_detection", re.IGNORECASE),
            re.compile(r"STANDARD CHARGER|Charging Host|Standard USB Host", re.IGNORECASE),
        ),
        weak_patterns=(re.compile(r"charger_type|chr_detect", re.IGNORECASE),),
    ),
    _RoleRule(
        role="charger_hw_control",
        category=SubsystemCategory.CHARGING_HW,
        description="Hardware charging voltage/current/PMIC register control (actual battery charging enablement)",
        exact_names=("lk_upmu_set_rg_vbat_cv_vth", "pchr_turn_on_charging", "chr_control_interface"),
        strong_patterns=(
            re.compile(r"\[lk_upmu_set_.*\]", re.IGNORECASE),
            re.compile(r"pchr_turn_on_charging|charging_enable|set_chr_current|vbat_cv_vth", re.IGNORECASE),
        ),
        weak_patterns=(re.compile(r"upmu_set_rg_chr|chr_en|charging current", re.IGNORECASE),),
    ),
    _RoleRule(
        role="charging_display_ui",
        category=SubsystemCategory.CHARGING_UI,
        description="Visual-only charging/low-battery/boot logo display (does NOT itself enable charging current)",
        exact_names=("mt_disp_show_charging", "mt_disp_show_low_battery", "mt_disp_show_boot_logo"),
        strong_patterns=(
            re.compile(r"mt_disp_show_(?:charging|low_battery|boot_logo)", re.IGNORECASE),
            re.compile(r"show_low_battery|show_charging", re.IGNORECASE),
        ),
        weak_patterns=(re.compile(r"low.?battery|charging.?logo|show logo|load_logo", re.IGNORECASE),),
    ),
]


def _apply_self_identifying_names(
    functions: Dict[int, FunctionInfo],
    string_index: StringIndex,
) -> None:


    cand_to_funcs: Dict[str, Set[int]] = {}
    cand_to_str: Dict[str, Tuple[int, str]] = {}

    for se in string_index.entries:
        if len(se.xref_functions) != 1:
            continue
        for pat in _SELF_FUNC_PATTERNS:
            m = pat.search(se.value)
            if m:
                cname = m.group(1)
                if cname.lower() in _NON_FUNC_TOKENS or len(cname) < 5 or len(cname) > 48:
                    continue
                fn_va = se.xref_functions[0]
                cand_to_funcs.setdefault(cname, set()).add(fn_va)
                cand_to_str.setdefault(cname, (se.vaddr, se.value))
                break

    for cname, fn_set in cand_to_funcs.items():
        if len(fn_set) != 1:
            continue
        fn_va = next(iter(fn_set))
        fn = functions.get(fn_va)
        if fn is None or fn.name_confidence == ConfidenceLevel.CONFIRMED:
            continue
        str_va, str_val = cand_to_str[cname]
        fn.name = cname
        fn.name_confidence = (
            ConfidenceLevel.CONFIRMED
            if fn.boundary_confidence == ConfidenceLevel.CONFIRMED
            else ConfidenceLevel.INFERRED
        )
        fn.evidence.append(
            Evidence(
                source="self_identifying_log_string",
                detail=f"Unique function referencing debug string '{str_val[:80]}' naming `{cname}`",
                address=str_va,
                weight=0.95,
            )
        )


def _discover_bootstrap2_from_kmain(
    functions: Dict[int, FunctionInfo],
    xrefs: List[XRef],
    base_info: BaseAddressResult,
) -> Optional[int]:

    kmain_va = base_info.linker_symbols.kmain_addr
    if kmain_va is None or kmain_va not in functions:

        for va, fn in functions.items():
            if fn.name == "kmain":
                kmain_va = va
                break
    if kmain_va is None or kmain_va not in functions:
        return None

    kmain_xrefs = [x for x in xrefs if x.source_func == kmain_va]
    bs2_str_refs = [
        x for x in kmain_xrefs if x.xref_type == XRefType.STRING_REF and x.target_preview.strip() == "bootstrap2"
    ]
    if not bs2_str_refs:
        return None

    str_ins = bs2_str_refs[0].source_addr

    near_fn_ptrs = [
        x
        for x in kmain_xrefs
        if x.xref_type == XRefType.FUNC_PTR and abs(x.source_addr - str_ins) <= 48 and x.target_addr in functions
    ]
    if not near_fn_ptrs:
        return None

    bs2_va = near_fn_ptrs[0].target_addr
    bs2_fn = functions[bs2_va]
    if bs2_fn.name_confidence != ConfidenceLevel.CONFIRMED:
        bs2_fn.name = "bootstrap2"
        bs2_fn.name_confidence = ConfidenceLevel.CONFIRMED
        bs2_fn.evidence.append(
            Evidence(
                source="kmain_thread_create",
                detail=(
                    f"Passed as entry function pointer alongside string 'bootstrap2' in kmain "
                    f"(0x{kmain_va:08x}) near 0x{str_ins:08x}"
                ),
                address=str_ins,
                weight=1.0,
            )
        )


    after_calls = sorted(
        [x for x in kmain_xrefs if x.xref_type == XRefType.CALL and str_ins < x.source_addr <= str_ins + 24],
        key=lambda x: x.source_addr,
    )
    if after_calls and after_calls[0].target_addr in functions:
        tc_fn = functions[after_calls[0].target_addr]
        if tc_fn.name_confidence == ConfidenceLevel.UNKNOWN:
            tc_fn.name = "thread_create"
            tc_fn.name_confidence = ConfidenceLevel.INFERRED
            tc_fn.evidence.append(
                Evidence(
                    source="kmain_thread_create",
                    detail=f"Called immediately after loading 'bootstrap2' string + entry pointer in kmain",
                    address=after_calls[0].source_addr,
                    weight=0.85,
                )
            )

    return bs2_va


def _extract_profile_callees(
    functions: Dict[int, FunctionInfo],
    xrefs: List[XRef],
) -> Dict[str, Tuple[int, int, str]]:


    by_func: Dict[int, List[XRef]] = {}
    for xr in xrefs:
        if xr.source_func is not None:
            by_func.setdefault(xr.source_func, []).append(xr)

    recovered: Dict[str, Tuple[int, int, str]] = {}

    for fva, fn_xrefs in by_func.items():
        prof_refs = [
            x for x in fn_xrefs if x.xref_type == XRefType.STRING_REF and _PROFILE_RE.search(x.target_preview)
        ]
        if len(prof_refs) < 2:
            continue


        call_xrefs = sorted([x for x in fn_xrefs if x.xref_type == XRefType.CALL], key=lambda x: x.source_addr)
        call_counts = Counter(x.target_addr for x in call_xrefs)
        utility_fns = {
            addr
            for addr, cnt in call_counts.items()
            if cnt >= max(3, len(prof_refs))
            or (addr in functions and len(functions[addr].callers) > 15)
        }

        for pref in prof_refs:
            m = _PROFILE_RE.search(pref.target_preview)
            if not m:
                continue
            label = re.sub(r"\s+", "_", m.group(1).strip().lower())

            prior_calls = [
                c
                for c in call_xrefs
                if pref.source_addr - 64 <= c.source_addr < pref.source_addr and c.target_addr not in utility_fns
            ]
            if prior_calls:
                cand_va = prior_calls[-1].target_addr
                if cand_va in functions and label not in recovered:
                    recovered[label] = (cand_va, fva, pref.target_preview)
                    fn = functions[cand_va]
                    if fn.name_confidence == ConfidenceLevel.UNKNOWN:
                        safe_name = re.sub(r"[^a-zA-Z0-9_]", "_", label)
                        fn.name = f"inferred_{safe_name}"
                        fn.name_confidence = ConfidenceLevel.INFERRED
                        fn.evidence.append(
                            Evidence(
                                source="mtk_profile_block",
                                detail=(
                                    f"Called immediately before '{pref.target_preview[:70]}' "
                                    f"inside orchestrator 0x{fva:08x}"
                                ),
                                address=prior_calls[-1].source_addr,
                                weight=0.75,
                            )
                        )
    return recovered


def _infer_video_printf_and_key_from_menu(
    functions: Dict[int, FunctionInfo],
    xrefs: List[XRef],
    menu_va: Optional[int],
) -> Tuple[Optional[int], Optional[int]]:

    if menu_va is None or menu_va not in functions:
        return None, None
    menu_calls = [x for x in xrefs if x.source_func == menu_va and x.xref_type == XRefType.CALL]
    if not menu_calls:
        return None, None


    menu_str_addrs = sorted(x.source_addr for x in xrefs if x.source_func == menu_va and x.xref_type == XRefType.STRING_REF)
    after_str_callees: Counter[int] = Counter()
    for s_addr in menu_str_addrs:
        near = [c for c in menu_calls if s_addr < c.source_addr <= s_addr + 20]
        if near:
            after_str_callees[near[0].target_addr] += 1

    video_printf_va: Optional[int] = None
    if after_str_callees:
        top_va, top_cnt = after_str_callees.most_common(1)[0]
        if top_cnt >= 4 and top_va in functions:
            video_printf_va = top_va
            fn = functions[top_va]
            if fn.name_confidence == ConfidenceLevel.UNKNOWN:
                fn.name = "inferred_video_printf"
                fn.name_confidence = ConfidenceLevel.INFERRED
                fn.evidence.append(
                    Evidence(
                        source="boot_menu_call_pattern",
                        detail=f"Called {top_cnt} times immediately after loading menu strings inside boot_mode_menu_select (0x{menu_va:08x})",
                        address=menu_va,
                        weight=0.80,
                    )
                )

    return video_printf_va, None


def _tag_functions_from_strings(functions: Dict[int, FunctionInfo], string_index: StringIndex) -> None:

    for fn in functions.values():
        tags: Set[str] = set(fn.subsystem_tags)
        for s_va in fn.string_ref_addrs:
            se = string_index.by_vaddr.get(s_va)
            if se:
                tags.update(se.tags)
        fn.subsystem_tags = sorted(tags)


def analyze_subsystems_and_boot_flow(
    functions: Dict[int, FunctionInfo],
    xrefs: List[XRef],
    string_index: StringIndex,
    base_info: BaseAddressResult,
    app_descriptors: List[AppDescriptorInfo],
) -> Tuple[List[SubsystemFinding], List[BootFlowStep], Dict[str, object], Dict[str, object]]:


    _apply_self_identifying_names(functions, string_index)
    bs2_va = _discover_bootstrap2_from_kmain(functions, xrefs, base_info)
    profile_callees = _extract_profile_callees(functions, xrefs)
    _tag_functions_from_strings(functions, string_index)

    findings: List[SubsystemFinding] = []
    role_to_finding: Dict[str, SubsystemFinding] = {}

    def _record(finding: SubsystemFinding) -> None:
        findings.append(finding)
        role_to_finding[finding.role] = finding


    entry_va = base_info.entry_point
    if entry_va is not None and entry_va in functions:
        fn = functions[entry_va]
        _record(
            SubsystemFinding(
                role="boot_entry",
                category=SubsystemCategory.BOOT_INIT,
                address=entry_va,
                function_name=fn.name,
                confidence=base_info.entry_confidence,
                isa=fn.isa,
                summary="Bootloader entry point / reset vector (_start)",
                evidence=list(fn.evidence),
            )
        )
    else:
        _record(
            SubsystemFinding(
                role="boot_entry",
                category=SubsystemCategory.BOOT_INIT,
                address=entry_va,
                function_name=None,
                confidence=ConfidenceLevel.UNKNOWN,
                summary="Entry point could not be verified inside a disassembled function.",
            )
        )


    kmain_fn: Optional[FunctionInfo] = None
    if base_info.linker_symbols.kmain_addr in functions:
        kmain_fn = functions[base_info.linker_symbols.kmain_addr]
    else:
        for fn in functions.values():
            if fn.name == "kmain":
                kmain_fn = fn
                break

    if kmain_fn is not None:
        _record(
            SubsystemFinding(
                role="kmain",
                category=SubsystemCategory.BOOT_INIT,
                address=kmain_fn.address,
                function_name=kmain_fn.name,
                confidence=kmain_fn.name_confidence,
                isa=kmain_fn.isa,
                summary="Little Kernel C entry point (initializes threads, heap, arch, platform_early_init, bootstrap2)",
                evidence=list(kmain_fn.evidence),
            )
        )
    else:
        _record(
            SubsystemFinding(
                role="kmain",
                category=SubsystemCategory.BOOT_INIT,
                address=None,
                function_name=None,
                confidence=ConfidenceLevel.UNKNOWN,
                summary="kmain was not located via crt0.S or ELF symbols.",
            )
        )


    if bs2_va is not None and bs2_va in functions:
        fn = functions[bs2_va]
        _record(
            SubsystemFinding(
                role="bootstrap2",
                category=SubsystemCategory.BOOT_INIT,
                address=bs2_va,
                function_name=fn.name,
                confidence=fn.name_confidence,
                isa=fn.isa,
                summary="Secondary LK bootstrap thread (calls platform_init, target_init, apps_init)",
                evidence=list(fn.evidence),
            )
        )
    else:
        _record(
            SubsystemFinding(
                role="bootstrap2",
                category=SubsystemCategory.BOOT_INIT,
                address=None,
                function_name=None,
                confidence=ConfidenceLevel.UNKNOWN,
                summary="bootstrap2 thread entry was not confirmed from kmain.",
            )
        )


    boot_app: Optional[AppDescriptorInfo] = None
    for app in app_descriptors:
        if app.name.lower() in ("mt_boot", "aboot", "boot"):
            boot_app = app
            break
    if boot_app is not None and (boot_app.init_func or boot_app.entry_func):
        app_va = boot_app.init_func or boot_app.entry_func
        fn = functions.get(app_va) if app_va is not None else None
        _record(
            SubsystemFinding(
                role="boot_app_init",
                category=SubsystemCategory.BOOT_INIT,
                address=app_va,
                function_name=fn.name if fn else f"app_{boot_app.name}_init",
                confidence=boot_app.confidence,
                isa=fn.isa if fn else None,
                summary=f"Primary LK boot application descriptor APP_START({boot_app.name}) @ table 0x{boot_app.table_vaddr:08x}",
                evidence=[
                    Evidence(
                        "app_descriptor",
                        f"APP_START({boot_app.name}) init=0x{(boot_app.init_func or 0):08x}, entry=0x{(boot_app.entry_func or 0):08x}",
                        boot_app.table_vaddr,
                        1.0,
                    )
                ],
            )
        )
    else:
        _record(
            SubsystemFinding(
                role="boot_app_init",
                category=SubsystemCategory.BOOT_INIT,
                address=None,
                function_name=None,
                confidence=ConfidenceLevel.UNKNOWN,
                summary="No mt_boot / aboot APP_START descriptor was verified.",
            )
        )


    if bs2_va is not None and bs2_va in functions:
        bs2_calls = [
            x.target_addr
            for x in sorted(
                [xr for xr in xrefs if xr.source_func == bs2_va and xr.xref_type == XRefType.CALL],
                key=lambda xr: xr.source_addr,
            )
            if x.target_addr in functions
        ]

        if len(bs2_calls) == 4:
            for c_va, hint_name in zip(bs2_calls, ("arch_init", "platform_init", "target_init", "apps_init")):
                cfn = functions[c_va]
                if cfn.name_confidence == ConfidenceLevel.UNKNOWN:
                    cfn.name = f"inferred_{hint_name}"
                    cfn.name_confidence = ConfidenceLevel.INFERRED
                    cfn.evidence.append(
                        Evidence(
                            "bootstrap2_sequence",
                            f"Called in standard LK bootstrap2 position for `{hint_name}` from 0x{bs2_va:08x}",
                            bs2_va,
                            0.75,
                        )
                    )


    modern_profile = any(
        any(
            marker in se.value.lower()
            for marker in (
                "oppo_boot_mode=%d",
                "load recovery image",
                "load boot image",
                "kernel enter normal boot",
                "reboot_meta_flag",
            )
        )
        for se in string_index.entries
    )
    modern_extra_patterns: Dict[str, Tuple[re.Pattern[str], ...]] = {
        "boot_mode_select": (
            re.compile(r"Kernel Enter Normal Boot", re.IGNORECASE),
            re.compile(r"reboot_meta_flag", re.IGNORECASE),
            re.compile(r"silence mode detect|sau mode detect|safe mode detect|Agingtest mode detect", re.IGNORECASE),
            re.compile(r"\[FASTBOOT\]\s*reboot to boot loader", re.IGNORECASE),
        ),
        "boot_linux_from_storage": (
            re.compile(r"load recovery image", re.IGNORECASE),
            re.compile(r"load boot image", re.IGNORECASE),
            re.compile(r"oppo_boot_mode=%d", re.IGNORECASE),
        ),
    }

    for rule in _ROLE_RULES:
        scored: List[Tuple[float, FunctionInfo, List[Evidence], bool]] = []

        for fn in functions.values():
            score = 0.0
            ev_list: List[Evidence] = []
            exact_match = False


            if fn.name in rule.exact_names:
                score += 10.0 if fn.name_confidence == ConfidenceLevel.CONFIRMED else 6.0
                exact_match = fn.name_confidence == ConfidenceLevel.CONFIRMED
                ev_list.append(
                    Evidence(
                        "function_name",
                        f"Function name `{fn.name}` ({fn.name_confidence.value}) matches role `{rule.role}`",
                        fn.address,
                        1.0 if exact_match else 0.75,
                    )
                )


            if rule.anti_patterns and any(ap.search(s) for ap in rule.anti_patterns for s in fn.string_refs):
                if not exact_match:
                    continue


            strong_hits = 0
            weak_hits = 0
            strong_patterns = rule.strong_patterns
            if modern_profile and rule.role in modern_extra_patterns:
                strong_patterns = tuple(strong_patterns) + modern_extra_patterns[rule.role]
            for s_idx, s_val in enumerate(fn.string_refs):
                s_va = fn.string_ref_addrs[s_idx] if s_idx < len(fn.string_ref_addrs) else None
                matched_strong = False
                for sp in strong_patterns:
                    if sp.search(s_val):
                        strong_hits += 1
                        score += 3.0
                        matched_strong = True
                        ev_list.append(
                            Evidence("string_xref", f"Strong string match: '{s_val[:85]}'", s_va, 0.85)
                        )
                        break
                if not matched_strong:
                    for wp in rule.weak_patterns:
                        if wp.search(s_val):
                            weak_hits += 1
                            score += 1.0
                            if weak_hits <= 3:
                                ev_list.append(
                                    Evidence("string_xref", f"Supporting string match: '{s_val[:85]}'", s_va, 0.5)
                                )
                            break

            if score >= 2.0:
                scored.append((score, fn, ev_list, exact_match))


        profile_map = {
            "boot_mode_select": ("boot_mode_select",),
            "pmic_init": ("pmic",),
            "battery_init": ("battery", "bat_init"),
            "mt_disp_init": ("disp_init", "mt_disp"),
            "charging_display_ui": ("show_logo", "load_logo", "charging"),
        }
        if rule.role in profile_map:
            for lbl, (cand_va, orch_va, raw_str) in profile_callees.items():
                if any(tok in lbl for tok in profile_map[rule.role]) and cand_va in functions:
                    fn = functions[cand_va]
                    ev = Evidence(
                        "mtk_profile_callee",
                        f"Callee preceding '{raw_str[:75]}' in 0x{orch_va:08x}",
                        cand_va,
                        0.85,
                    )
                    scored.append((6.5, fn, [ev], False))


        best_by_va: Dict[int, Tuple[float, FunctionInfo, List[Evidence], bool]] = {}
        for sc, fn, evs, ex in scored:
            prev = best_by_va.get(fn.address)
            if prev is None or sc > prev[0]:
                best_by_va[fn.address] = (sc, fn, evs, ex)

        ranked = sorted(best_by_va.values(), key=lambda x: (-x[0], x[1].address))
        if rule.role == "boot_mode_menu_select":
            ranked = [item for item in ranked if item[3] or item[1].size >= 160]
        if ranked:
            top_score, top_fn, top_ev, is_exact = ranked[0]
            conf = ConfidenceLevel.CONFIRMED if is_exact else ConfidenceLevel.INFERRED


            if top_fn.name_confidence == ConfidenceLevel.UNKNOWN and top_score >= 3.0:
                top_fn.name = f"inferred_{rule.role}"
                top_fn.name_confidence = ConfidenceLevel.INFERRED
                top_fn.evidence.extend(top_ev[:2])

            alts = [
                {
                    "address": f"0x{fn.address:08x}",
                    "name": fn.name,
                    "score": round(sc, 2),
                    "confidence": ConfidenceLevel.CONFIRMED.value if ex else ConfidenceLevel.INFERRED.value,
                }
                for sc, fn, _e, ex in ranked[1:5]
            ]
            _record(
                SubsystemFinding(
                    role=rule.role,
                    category=rule.category,
                    address=top_fn.address,
                    function_name=top_fn.name,
                    confidence=conf,
                    isa=top_fn.isa,
                    summary=rule.description,
                    alternative_candidates=alts,
                    evidence=top_ev[:6],
                )
            )
        else:
            _record(
                SubsystemFinding(
                    role=rule.role,
                    category=rule.category,
                    address=None,
                    function_name=None,
                    confidence=ConfidenceLevel.UNKNOWN,
                    summary=f"Not located: {rule.description} (no matching symbols or string XREFs verified).",
                )
            )


    menu_finding = role_to_finding.get("boot_mode_menu_select")
    video_printf_va, _ = _infer_video_printf_and_key_from_menu(
        functions,
        xrefs,
        menu_finding.address if menu_finding else None,
    )
    if video_printf_va is not None and video_printf_va in functions:
        vfn = functions[video_printf_va]
        _record(
            SubsystemFinding(
                role="video_printf",
                category=SubsystemCategory.DISPLAY,
                address=vfn.address,
                function_name=vfn.name,
                confidence=vfn.name_confidence,
                isa=vfn.isa,
                summary="On-screen framebuffer text output function inferred from boot menu string rendering calls",
                evidence=list(vfn.evidence),
            )
        )
    else:
        _record(
            SubsystemFinding(
                role="video_printf",
                category=SubsystemCategory.DISPLAY,
                address=None,
                function_name=None,
                confidence=ConfidenceLevel.UNKNOWN,
                summary="Framebuffer text printing routine (video_printf) was not confirmed.",
            )
        )


    boot_flow = _build_boot_flow(role_to_finding, functions)


    display_input_assessment = _build_display_input_assessment(role_to_finding, string_index)
    charging_assessment = _build_charging_assessment(role_to_finding, string_index)

    return findings, boot_flow, display_input_assessment, charging_assessment


def _build_boot_flow(
    role_map: Dict[str, SubsystemFinding],
    functions: Dict[int, FunctionInfo],
) -> List[BootFlowStep]:

    stage_specs = [
        ("Stage 1: Reset / crt0", "boot_entry"),
        ("Stage 2: LK Kernel Main", "kmain"),
        ("Stage 3: Bootstrap Thread", "bootstrap2"),
        ("Stage 4: Platform Hardware Init", "platform_init"),
        ("Stage 5: LK Apps Launcher", "apps_init"),
        ("Stage 6: Main Boot App (mt_boot/aboot)", "boot_app_init"),
        ("Stage 7: Boot-Mode Decision", "boot_mode_select"),
        ("Stage 7b: Built-in Boot Menu (if present)", "boot_mode_menu_select"),
        ("Stage 8a: Normal Android Boot Load", "boot_linux_from_storage"),
        ("Stage 8b: Recovery Boot Load", "recovery_load"),
        ("Stage 8c: Fastboot Mode Entry", "fastboot_init"),
        ("Stage 9: Kernel Handoff", "boot_linux"),
    ]

    steps: List[BootFlowStep] = []
    for stage_label, role in stage_specs:
        f = role_map.get(role)
        if f is None or f.address is None:
            steps.append(
                BootFlowStep(
                    stage=stage_label,
                    role=role,
                    address=None,
                    function_name="<UNKNOWN>",
                    confidence=ConfidenceLevel.UNKNOWN,
                    notes="Not yet located via static analysis; verify manually or import symbols.",
                )
            )
            continue

        fn = functions.get(f.address)
        next_targets: List[str] = []
        if fn is not None:
            for c_va in fn.callees[:8]:
                cfn = functions.get(c_va)
                if cfn is not None:
                    next_targets.append(f"{cfn.name} (0x{c_va:08x})")
        steps.append(
            BootFlowStep(
                stage=stage_label,
                role=role,
                address=f.address,
                function_name=f.function_name or f"sub_{f.address:08x}",
                confidence=f.confidence,
                next_targets=next_targets,
                notes=f.summary,
            )
        )
    return steps


def _build_display_input_assessment(
    role_map: Dict[str, SubsystemFinding],
    string_index: StringIndex,
) -> Dict[str, object]:
    disp = role_map.get("mt_disp_init")
    disp_pwr = role_map.get("mt_disp_power_update")
    vprintf = role_map.get("video_printf")
    kpd = role_map.get("kpd_init")
    key = role_map.get("key_detect")
    menu = role_map.get("boot_mode_menu_select")

    lcm_strings = [
        s.value
        for s in string_index.entries
        if any(k in s.value.lower() for k in ("lcm", "mtkfb", "dsi", "dbi", "dpi", "fb_offset"))
    ][:25]
    key_strings = [
        s.value
        for s in string_index.entries
        if any(k in s.value.lower() for k in ("volume_", "powerkey", "kpd ", "detect key", "special keys"))
    ][:25]

    return {
        "display_init_found": bool(disp and disp.address is not None),
        "display_init_confidence": disp.confidence.value if disp else ConfidenceLevel.UNKNOWN.value,
        "display_power_or_fb_found": bool(disp_pwr and disp_pwr.address is not None),
        "text_renderer_found": bool(vprintf and vprintf.address is not None),
        "built_in_boot_menu_present": bool(menu and menu.address is not None),
        "keypad_init_found": bool(kpd and kpd.address is not None),
        "key_detect_found": bool(key and key.address is not None),
        "lcm_and_display_strings_sample": lcm_strings,
        "input_and_key_strings_sample": key_strings,
        "notes": (
            "Built-in MTK boot menu strings/functions detected — inspect `boot_mode_menu_select` in Phase Two "
            "before designing any custom boot menu integration."
            if (menu and menu.address is not None)
            else "No built-in boot menu detected; display and key primitives must be individually verified."
        ),
    }


def _build_charging_assessment(
    role_map: Dict[str, SubsystemFinding],
    string_index: StringIndex,
) -> Dict[str, object]:

    pmic = role_map.get("pmic_init")
    bat = role_map.get("battery_init")
    chr_det = role_map.get("charger_detect")
    chr_hw = role_map.get("charger_hw_control")
    chr_ui = role_map.get("charging_display_ui")

    pmic_strings = [
        s.value for s in string_index.entries if "pmic" in s.value.lower() or "upmu" in s.value.lower()
    ][:25]
    bat_chr_strings = [
        s.value
        for s in string_index.entries
        if any(k in s.value.lower() for k in ("charger", "battery", "vbat", "kpoc", "clv", "sc_mod"))
    ][:25]
    kpoc_detected = any(
        k in s.value.lower()
        for s in string_index.entries
        for k in ("kpoc", "power off charging", "power_off_charging", "low_power_off_charging", "clv")
    )

    hw_components_present = sum(
        1 for f in (pmic, bat, chr_det, chr_hw) if f is not None and f.address is not None
    )

    return {
        "hardware_charging": {
            "pmic_init_found": bool(pmic and pmic.address is not None),
            "pmic_confidence": pmic.confidence.value if pmic else ConfidenceLevel.UNKNOWN.value,
            "battery_init_found": bool(bat and bat.address is not None),
            "battery_confidence": bat.confidence.value if bat else ConfidenceLevel.UNKNOWN.value,
            "charger_detection_found": bool(chr_det and chr_det.address is not None),
            "charger_hw_control_found": bool(chr_hw and chr_hw.address is not None),
            "kpoc_or_clv_strings_detected": kpoc_detected,
            "pmic_strings_sample": pmic_strings,
            "battery_charger_strings_sample": bat_chr_strings,
        },
        "visual_charging_ui_only": {
            "charging_display_ui_found": bool(chr_ui and chr_ui.address is not None),
            "charging_display_confidence": chr_ui.confidence.value if chr_ui else ConfidenceLevel.UNKNOWN.value,
            "warning": (
                "Visual charging/battery logo rendering is strictly UI-only and does NOT guarantee "
                "PMIC charging current enablement or watchdog/thermal safety."
            ),
        },
        "summary": (
            f"Detected {hw_components_present}/4 hardware PMIC/battery/charger subsystems in LK. "
            "Hardware charging routines must be verified separately from logo/framebuffer drawing "
            "and must never be double-initialized."
        ),
    }
