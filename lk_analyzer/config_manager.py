from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from .boot_warning import (
    ORANGE_WARNING_REPLACEMENT,
    ORANGE_WARNING_SIZE,
    config_bool,
    discover_orange_state_warning_patch,
    orange_warning_config_from_patch,
)
from .cert_bypass import CertBypassError, normalize_cert_bypass_mode
from .device_info import DeviceIdentity, detect_device_identity
from .engine import AnalysisSession
from .integration_planner import IntegrationPlan, plan_boot_menu_integration
from .models import Architecture, InstructionSet
from .modern_menu import discover_modern_text_menu_primitives
from .themes import DEFAULT_THEME
from .ui_patcher import VIVID_THEMES, discover_ui_primitives

_BRANCH_TARGET_RE = re.compile(r"#(0x[0-9a-fA-F]+|\d+)$")
_KCONFIG_LINE_RE = re.compile(r"^([A-Z0-9_]+)=(.*)$")
_EXTRA_PREFIXES = (
    "CONFIG_PATCH_EXTRA_",
    "CONFIG_PATCH_EXTRA2_",
    "CONFIG_PATCH_EXTRA3_",
    "CONFIG_PATCH_EXTRA4_",
)


@dataclass
class ConfigValidationResult:
    valid: bool
    binary_hash_matched: bool
    checked_addresses: List[Dict[str, Any]] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    patch_file_offset: Optional[int] = None
    patch_isa: Optional[InstructionSet] = None
    decoded_original: Optional[str] = None
    decoded_replacement: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "valid": self.valid,
            "binary_hash_matched": self.binary_hash_matched,
            "checked_addresses": self.checked_addresses,
            "errors": self.errors,
            "warnings": self.warnings,
            "patch_file_offset": f"0x{self.patch_file_offset:x}" if self.patch_file_offset is not None else None,
            "patch_isa": self.patch_isa.value if self.patch_isa else None,
            "decoded_original": self.decoded_original,
            "decoded_replacement": self.decoded_replacement,
        }


def _hex(val: Optional[int]) -> Optional[str]:
    return f"0x{val:08x}" if val is not None else None


def parse_hex_or_int(val: Any) -> Optional[int]:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, int):
        return val
    if isinstance(val, str):
        s = val.strip().strip('"')
        if not s or s.lower() in ("null", "none", "unknown", "unset", "n"):
            return None
        try:
            return int(s, 0)
        except ValueError:
            return None
    return None


def _fmt_kval(val: Any, is_hex: bool = False) -> str:
    if val is None:
        return "unset"
    if isinstance(val, bool):
        return "y" if val else "n"
    if isinstance(val, int):
        return f"0x{val:08x}" if is_hex else str(val)
    s = str(val)
    if is_hex and s.startswith("0x"):
        return s
    return f'"{s}"'


def _parse_kval(raw: str) -> Any:
    s = raw.strip()
    if s == "y":
        return True
    if s == "n":
        return False
    if s.lower() in ("unset", "none", "null", ""):
        return None
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        return s[1:-1]
    if s.lower().startswith("0x"):
        return s.lower()
    if s.isdigit():
        return int(s)
    return s


def _set_extra_patch_config(cfg: Dict[str, Any], extras: List[Dict[str, Any]]) -> None:
    for key in list(cfg):
        if any(key.startswith(prefix) for prefix in _EXTRA_PREFIXES):
            cfg.pop(key, None)
    for idx, extra in enumerate(extras[: len(_EXTRA_PREFIXES)]):
        prefix = _EXTRA_PREFIXES[idx]
        cfg[prefix + "ADDR"] = extra.get("address")
        cfg[prefix + "FILE_OFFSET"] = (
            f"0x{int(extra['file_offset']):x}" if extra.get("file_offset") is not None else None
        )
        cfg[prefix + "SIZE"] = extra.get("size")
        cfg[prefix + "ORIGINAL_SHA256"] = extra.get("original_sha256")
        cfg[prefix + "REPLACEMENT_BYTES"] = extra.get("replacement_bytes_hex")
        cfg[prefix + "REPLACEMENT_SHA256"] = extra.get("replacement_sha256")


def generate_kconfig(
    session: AnalysisSession,
    plan: Optional[IntegrationPlan] = None,
    patch_mode: str = "vivid-ui",
    ui_theme: str = DEFAULT_THEME,
    auto_boot_menu: bool = True,
    device_identity: Optional[DeviceIdentity] = None,
    device_name: Optional[str] = None,
    cert_bypass_mode: str = "auto",
    disable_orange_warning: bool = False,
) -> Dict[str, Any]:
    r = session.report
    c = r.container
    a = r.arch
    b = r.base_info
    recon = r.boot_flow_reconstruction
    role_map = {f.role: f for f in r.subsystem_findings}
    if device_identity is None:
        device_identity = detect_device_identity(r, device_name)

    if plan is None:
        plan = plan_boot_menu_integration(session, patch_mode=patch_mode, ui_theme=ui_theme)

    ui_prim = discover_ui_primitives(session)
    modern_prim = None
    if plan is not None and plan.strategy == "MODERN_TEXT_BOOT_MENU":
        modern_prim = discover_modern_text_menu_primitives(session.report, session.addr_space, session.disassembler)

    def _role_addr(role: str) -> Optional[int]:
        f = role_map.get(role)
        return f.address if f else None

    video_printf_addr = _role_addr("video_printf")
    if modern_prim is not None and modern_prim.supported and modern_prim.video_printf_addr is not None:
        video_printf_addr = modern_prim.video_printf_addr

    reusable_map = {rf.capability: rf for rf in (recon.reusable_functions if recon else [])}
    key_read_addr = (
        reusable_map["hardware_key_poll"].address
        if "hardware_key_poll" in reusable_map and reusable_map["hardware_key_poll"].address is not None
        else _role_addr("key_detect")
    )
    normal_boot_va = (
        recon.kernel_storage_loader
        if (recon and recon.kernel_storage_loader)
        else _role_addr("boot_linux_from_storage")
    )

    modern_profile = plan is not None and plan.strategy == "MODERN_TEXT_BOOT_MENU"
    effective_mode = patch_mode
    if patch_mode == "vivid-ui" and not ui_prim.ready and not modern_profile:
        effective_mode = "minimal"

    cfg: Dict[str, Any] = {
        "CONFIG_PROJECT": "Universal_LK_Boot_Menu",
        "CONFIG_DEVICE_NAME": device_identity.display_name,
        "CONFIG_DEVICE_SLUG": device_identity.slug,
        "CONFIG_DEVICE_PROJECT": device_identity.project,
        "CONFIG_DEVICE_PROJECT_CODE": device_identity.project_code,
        "CONFIG_LK_BUILD_VERSION": device_identity.build_version,
        "CONFIG_ARCH": a.architecture.value,
        "CONFIG_ARCH_ARM32": a.architecture == Architecture.ARM32,
        "CONFIG_ARCH_ARM64": a.architecture == Architecture.ARM64,
        "CONFIG_ISA": a.instruction_set.value,
        "CONFIG_SOC": r.soc_hints[0] if r.soc_hints else "UNKNOWN",
        "CONFIG_BINARY_FILE": Path(c.file_path).name,
        "CONFIG_BINARY_SIZE": c.file_size,
        "CONFIG_BINARY_SHA256": c.sha256,
        "CONFIG_IMAGE_FORMAT": c.image_format.value,
        "CONFIG_PAYLOAD_OFFSET": f"0x{c.payload_offset:x}",
        "CONFIG_PAYLOAD_SIZE": c.payload_size,
        "CONFIG_IMAGE_BASE_ADDR": _hex(b.base_address),
        "CONFIG_IMAGE_LOAD_ADDR": _hex(b.load_address),
        "CONFIG_IMAGE_ENTRY_POINT": _hex(b.entry_point),
        "CONFIG_LK_BOOT_ENTRY": _hex(b.entry_point),
        "CONFIG_LK_KMAIN": _hex(_role_addr("kmain")),
        "CONFIG_LK_BOOTSTRAP2": _hex(_role_addr("bootstrap2")),
        "CONFIG_LK_PLATFORM_INIT": _hex(_role_addr("platform_init")),
        "CONFIG_LK_BOOT_APP_INIT": _hex(_role_addr("boot_app_init")),
        "CONFIG_LK_BOOT_DECISION_FUNC": _hex(recon.boot_decision_function if recon else _role_addr("boot_mode_select")),
        "CONFIG_LK_BOOT_MENU_GATE_FUNC": _hex(recon.boot_menu_gate_function if recon else None),
        "CONFIG_LK_BOOT_MENU_FUNC": _hex(recon.built_in_boot_menu_function if recon else _role_addr("boot_mode_menu_select")),
        "CONFIG_LK_NORMAL_BOOT_FUNC": _hex(normal_boot_va),
        "CONFIG_LK_RECOVERY_FUNC": _hex(_role_addr("recovery_load")),
        "CONFIG_LK_FASTBOOT_FUNC": _hex(_role_addr("fastboot_init")),
        "CONFIG_LK_KERNEL_HANDOFF_FUNC": _hex(_role_addr("boot_linux")),
        "CONFIG_LK_G_BOOT_MODE_ADDR": _hex(recon.boot_mode_var.variable_address if recon else None),
        "CONFIG_DISP_INIT_FUNC": _hex(_role_addr("mt_disp_init")),
        "CONFIG_DISP_POWER_FUNC": _hex(ui_prim.mt_disp_power_addr or _role_addr("mt_disp_power_update")),
        "CONFIG_DISP_VIDEO_PRINTF": _hex(video_printf_addr),
        "CONFIG_DISP_PIXEL_FORMAT": (
            modern_prim.pixel_format
            if (modern_prim is not None and modern_prim.pixel_format != "UNKNOWN")
            else ui_prim.pixel_format
        ),
        "CONFIG_DISP_PGD_PTR": _hex(
            modern_prim.pgd_ptr_var if (modern_prim is not None and modern_prim.pgd_ptr_var) else ui_prim.pgd_ptr_var
        ),
        "CONFIG_DISP_FGX_ADDR": _hex(
            modern_prim.fgx_var if (modern_prim is not None and modern_prim.fgx_var) else ui_prim.fgx_var
        ),
        "CONFIG_DISP_BGX_ADDR": _hex(
            modern_prim.bgx_var if (modern_prim is not None and modern_prim.bgx_var) else ui_prim.bgx_var
        ),
        "CONFIG_DISP_EORX_ADDR": _hex(
            modern_prim.eorx_var if (modern_prim is not None and modern_prim.eorx_var) else ui_prim.eorx_var
        ),
        "CONFIG_INPUT_KPD_INIT": _hex(_role_addr("kpd_init")),
        "CONFIG_INPUT_KEY_READ": _hex(key_read_addr),
        "CONFIG_INPUT_POWER_KEY": _hex(_role_addr("key_detect")),
        "CONFIG_POWER_PMIC_INIT": _hex(_role_addr("pmic_init")),
        "CONFIG_POWER_PMIC_IO": _hex(_role_addr("pmic_io_interface")),
        "CONFIG_POWER_BATTERY_INIT": _hex(_role_addr("battery_init")),
        "CONFIG_POWER_CHARGER_DETECT": _hex(_role_addr("charger_detect")),
        "CONFIG_POWER_CHARGER_HW_CTRL": _hex(_role_addr("charger_hw_control")),
        "CONFIG_POWER_CHARGING_UI": _hex(_role_addr("charging_display_ui")),
        "CONFIG_POWER_WDT_DISABLE": _hex(modern_prim.wdt_disable_addr if modern_prim is not None else None),
        "CONFIG_POWER_WDT_RESTART": _hex(modern_prim.wdt_restart_addr if modern_prim is not None else None),
        "CONFIG_PATCH_MODE": effective_mode,
        "CONFIG_PATCH_UI_THEME": ui_theme,
        "CONFIG_PATCH_AUTO_BOOT_MENU": auto_boot_menu,
        "CONFIG_PATCH_CERT_BYPASS": cert_bypass_mode,
        "CONFIG_PATCH_DISABLE_ORANGE_WARNING": bool(disable_orange_warning),
        "CONFIG_PATCH_STRATEGY": plan.strategy,
        "CONFIG_PATCH_INTEGRATION_ADDR": _hex(plan.integration_address),
        "CONFIG_PATCH_FILE_OFFSET": f"0x{plan.integration_file_offset:x}" if plan.integration_file_offset is not None else None,
        "CONFIG_PATCH_ISA": plan.integration_isa.value if plan.integration_isa else None,
        "CONFIG_PATCH_BRANCH_TARGET": _hex(plan.branch_target_address),
        "CONFIG_PATCH_ORIGINAL_BYTES": plan.original_bytes_hex,
        "CONFIG_PATCH_REPLACEMENT_BYTES": plan.replacement_bytes_hex,
        "CONFIG_PATCH_READY": bool(plan.ready),
        "CONFIG_PATCH_VERIFIED": False,
    }
    if plan.extra_patches:
        _set_extra_patch_config(cfg, plan.extra_patches)
    if disable_orange_warning:
        warning_patch, _warning_error = discover_orange_state_warning_patch(session)
        if warning_patch is not None:
            cfg.update(orange_warning_config_from_patch(warning_patch))
    return cfg


def apply_plan_to_config(cfg: Dict[str, Any], plan: IntegrationPlan) -> None:
    cfg["CONFIG_PATCH_STRATEGY"] = plan.strategy
    cfg["CONFIG_PATCH_INTEGRATION_ADDR"] = _hex(plan.integration_address)
    cfg["CONFIG_PATCH_FILE_OFFSET"] = (
        f"0x{plan.integration_file_offset:x}" if plan.integration_file_offset is not None else None
    )
    cfg["CONFIG_PATCH_ISA"] = plan.integration_isa.value if plan.integration_isa else None
    cfg["CONFIG_PATCH_BRANCH_TARGET"] = _hex(plan.branch_target_address)
    cfg["CONFIG_PATCH_ORIGINAL_BYTES"] = plan.original_bytes_hex
    cfg["CONFIG_PATCH_REPLACEMENT_BYTES"] = plan.replacement_bytes_hex
    cfg["CONFIG_PATCH_READY"] = bool(plan.ready)
    _set_extra_patch_config(cfg, plan.extra_patches)


def format_kconfig(cfg: Dict[str, Any]) -> str:
    groups = [
        [
            ("CONFIG_PROJECT", False),
            ("CONFIG_DEVICE_NAME", False),
            ("CONFIG_DEVICE_SLUG", False),
            ("CONFIG_DEVICE_PROJECT", False),
            ("CONFIG_DEVICE_PROJECT_CODE", False),
            ("CONFIG_LK_BUILD_VERSION", False),
            ("CONFIG_ARCH", False),
            ("CONFIG_ARCH_ARM32", False),
            ("CONFIG_ARCH_ARM64", False),
            ("CONFIG_ISA", False),
            ("CONFIG_SOC", False),
        ],
        [
            ("CONFIG_BINARY_FILE", False),
            ("CONFIG_BINARY_SIZE", False),
            ("CONFIG_BINARY_SHA256", False),
            ("CONFIG_IMAGE_FORMAT", False),
            ("CONFIG_PAYLOAD_OFFSET", True),
            ("CONFIG_PAYLOAD_SIZE", False),
        ],
        [
            ("CONFIG_IMAGE_BASE_ADDR", True),
            ("CONFIG_IMAGE_LOAD_ADDR", True),
            ("CONFIG_IMAGE_ENTRY_POINT", True),
        ],
        [
            ("CONFIG_LK_BOOT_ENTRY", True),
            ("CONFIG_LK_KMAIN", True),
            ("CONFIG_LK_BOOTSTRAP2", True),
            ("CONFIG_LK_PLATFORM_INIT", True),
            ("CONFIG_LK_BOOT_APP_INIT", True),
            ("CONFIG_LK_BOOT_DECISION_FUNC", True),
            ("CONFIG_LK_BOOT_MENU_GATE_FUNC", True),
            ("CONFIG_LK_BOOT_MENU_FUNC", True),
            ("CONFIG_LK_NORMAL_BOOT_FUNC", True),
            ("CONFIG_LK_RECOVERY_FUNC", True),
            ("CONFIG_LK_FASTBOOT_FUNC", True),
            ("CONFIG_LK_KERNEL_HANDOFF_FUNC", True),
            ("CONFIG_LK_G_BOOT_MODE_ADDR", True),
        ],
        [
            ("CONFIG_DISP_INIT_FUNC", True),
            ("CONFIG_DISP_POWER_FUNC", True),
            ("CONFIG_DISP_VIDEO_PRINTF", True),
            ("CONFIG_DISP_PIXEL_FORMAT", False),
            ("CONFIG_DISP_PGD_PTR", True),
            ("CONFIG_DISP_FGX_ADDR", True),
            ("CONFIG_DISP_BGX_ADDR", True),
            ("CONFIG_DISP_EORX_ADDR", True),
        ],
        [
            ("CONFIG_INPUT_KPD_INIT", True),
            ("CONFIG_INPUT_KEY_READ", True),
            ("CONFIG_INPUT_POWER_KEY", True),
        ],
        [
            ("CONFIG_POWER_PMIC_INIT", True),
            ("CONFIG_POWER_PMIC_IO", True),
            ("CONFIG_POWER_BATTERY_INIT", True),
            ("CONFIG_POWER_CHARGER_DETECT", True),
            ("CONFIG_POWER_CHARGER_HW_CTRL", True),
            ("CONFIG_POWER_CHARGING_UI", True),
            ("CONFIG_POWER_WDT_DISABLE", True),
            ("CONFIG_POWER_WDT_RESTART", True),
        ],
        [
            ("CONFIG_PATCH_MODE", False),
            ("CONFIG_PATCH_UI_THEME", False),
            ("CONFIG_PATCH_AUTO_BOOT_MENU", False),
            ("CONFIG_PATCH_CERT_BYPASS", False),
            ("CONFIG_PATCH_DISABLE_ORANGE_WARNING", False),
            ("CONFIG_PATCH_ORANGE_WARNING_ADDR", True),
            ("CONFIG_PATCH_ORANGE_WARNING_FILE_OFFSET", True),
            ("CONFIG_PATCH_ORANGE_WARNING_SIZE", False),
            ("CONFIG_PATCH_ORANGE_WARNING_ORIGINAL_SHA256", False),
            ("CONFIG_PATCH_ORANGE_WARNING_REPLACEMENT_BYTES", False),
            ("CONFIG_PATCH_ORANGE_WARNING_REPLACEMENT_SHA256", False),
            ("CONFIG_PATCH_STRATEGY", False),
            ("CONFIG_PATCH_INTEGRATION_ADDR", True),
            ("CONFIG_PATCH_FILE_OFFSET", True),
            ("CONFIG_PATCH_ISA", False),
            ("CONFIG_PATCH_BRANCH_TARGET", True),
            ("CONFIG_PATCH_ORIGINAL_BYTES", False),
            ("CONFIG_PATCH_REPLACEMENT_BYTES", False),
            ("CONFIG_PATCH_EXTRA_ADDR", True),
            ("CONFIG_PATCH_EXTRA_FILE_OFFSET", True),
            ("CONFIG_PATCH_EXTRA_SIZE", False),
            ("CONFIG_PATCH_EXTRA_ORIGINAL_SHA256", False),
            ("CONFIG_PATCH_EXTRA_REPLACEMENT_BYTES", False),
            ("CONFIG_PATCH_EXTRA_REPLACEMENT_SHA256", False),
            ("CONFIG_PATCH_EXTRA2_ADDR", True),
            ("CONFIG_PATCH_EXTRA2_FILE_OFFSET", True),
            ("CONFIG_PATCH_EXTRA2_SIZE", False),
            ("CONFIG_PATCH_EXTRA2_ORIGINAL_SHA256", False),
            ("CONFIG_PATCH_EXTRA2_REPLACEMENT_BYTES", False),
            ("CONFIG_PATCH_EXTRA2_REPLACEMENT_SHA256", False),
            ("CONFIG_PATCH_EXTRA3_ADDR", True),
            ("CONFIG_PATCH_EXTRA3_FILE_OFFSET", True),
            ("CONFIG_PATCH_EXTRA3_SIZE", False),
            ("CONFIG_PATCH_EXTRA3_ORIGINAL_SHA256", False),
            ("CONFIG_PATCH_EXTRA3_REPLACEMENT_BYTES", False),
            ("CONFIG_PATCH_EXTRA3_REPLACEMENT_SHA256", False),
            ("CONFIG_PATCH_EXTRA4_ADDR", True),
            ("CONFIG_PATCH_EXTRA4_FILE_OFFSET", True),
            ("CONFIG_PATCH_EXTRA4_SIZE", False),
            ("CONFIG_PATCH_EXTRA4_ORIGINAL_SHA256", False),
            ("CONFIG_PATCH_EXTRA4_REPLACEMENT_BYTES", False),
            ("CONFIG_PATCH_EXTRA4_REPLACEMENT_SHA256", False),
            ("CONFIG_PATCH_READY", False),
            ("CONFIG_PATCH_VERIFIED", False),
        ],
    ]

    lines: List[str] = []
    emitted = set()
    for grp in groups:
        for key, is_hex in grp:
            if key in cfg:
                lines.append(f"{key}={_fmt_kval(cfg[key], is_hex=is_hex)}")
                emitted.add(key)
        lines.append("")

    for key, val in cfg.items():
        if key not in emitted:
            lines.append(f"{key}={_fmt_kval(val)}")

    return "\n".join(lines).strip() + "\n"


def save_kconfig(cfg: Dict[str, Any], output_path: str) -> str:
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(format_kconfig(cfg), encoding="utf-8")
    return str(out.resolve())


def load_kconfig(config_path: str) -> Dict[str, Any]:
    path = Path(config_path)
    if not path.is_file():
        raise FileNotFoundError(f"Kconfig file not found: {config_path}")
    cfg: Dict[str, Any] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("#"):
            m_unset = re.match(r"^#\s*([A-Z0-9_]+)\s+is\s+not\s+set$", line)
            if m_unset:
                cfg[m_unset.group(1)] = False
            continue
        m = _KCONFIG_LINE_RE.match(line)
        if m:
            cfg[m.group(1)] = _parse_kval(m.group(2))
    return cfg


def _resolve_isa(isa_str: Optional[str], arch: Architecture) -> InstructionSet:
    if arch == Architecture.ARM64:
        return InstructionSet.AARCH64
    if isa_str:
        low = str(isa_str).strip().lower()
        if "thumb" in low:
            return InstructionSet.THUMB
        if low == "arm":
            return InstructionSet.ARM
        if "aarch64" in low or "arm64" in low:
            return InstructionSet.AARCH64
    return InstructionSet.THUMB if arch == Architecture.ARM32 else InstructionSet.UNKNOWN


def _find_containing_function(session: AnalysisSession, va: int):
    for fn in session.report.functions.values():
        if fn.address <= va < fn.end_address:
            return fn
    return None


def kconfig_to_patch_dict(cfg: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "architecture": cfg.get("CONFIG_ARCH"),
        "source_binary": {
            "sha256": cfg.get("CONFIG_BINARY_SHA256"),
        },
        "image": {
            "base_address": cfg.get("CONFIG_IMAGE_BASE_ADDR"),
        },
        "patch": {
            "strategy": cfg.get("CONFIG_PATCH_STRATEGY"),
            "integration_address": cfg.get("CONFIG_PATCH_INTEGRATION_ADDR"),
            "integration_isa": cfg.get("CONFIG_PATCH_ISA"),
            "original_bytes": cfg.get("CONFIG_PATCH_ORIGINAL_BYTES"),
            "replacement_bytes": cfg.get("CONFIG_PATCH_REPLACEMENT_BYTES"),
            "verified": bool(cfg.get("CONFIG_PATCH_VERIFIED", False)),
        },
    }


def validate_kconfig_against_binary(
    cfg: Dict[str, Any],
    session: AnalysisSession,
    allow_hash_mismatch: bool = False,
) -> ConfigValidationResult:
    res = ConfigValidationResult(valid=False, binary_hash_matched=False)
    r = session.report
    addr_space = session.addr_space
    disasm = session.disassembler

    cfg_sha = cfg.get("CONFIG_BINARY_SHA256")
    if isinstance(cfg_sha, str) and cfg_sha:
        if cfg_sha.lower() == r.container.sha256.lower():
            res.binary_hash_matched = True
        else:
            msg = (
                f"CONFIG_BINARY_SHA256 mismatch: config={cfg_sha[:16]}... "
                f"vs target={r.container.sha256[:16]}..."
            )
            if allow_hash_mismatch:
                res.warnings.append(msg)
            else:
                res.errors.append(msg)
    else:
        res.warnings.append("CONFIG_BINARY_SHA256 is unset; cannot verify binary identity.")

    cfg_arch = str(cfg.get("CONFIG_ARCH", "")).upper()
    if cfg_arch and cfg_arch != r.arch.architecture.value:
        res.errors.append(f"CONFIG_ARCH mismatch: config={cfg_arch}, target={r.arch.architecture.value}.")

    cfg_base = parse_hex_or_int(cfg.get("CONFIG_IMAGE_BASE_ADDR"))
    if cfg_base is None:
        res.errors.append("CONFIG_IMAGE_BASE_ADDR is unset.")
    elif r.base_info.base_address is not None and cfg_base != r.base_info.base_address:
        res.errors.append(
            f"CONFIG_IMAGE_BASE_ADDR mismatch: config=0x{cfg_base:08x}, analyzed=0x{r.base_info.base_address:08x}."
        )

    code_keys = [
        "CONFIG_LK_BOOT_ENTRY",
        "CONFIG_LK_KMAIN",
        "CONFIG_LK_BOOTSTRAP2",
        "CONFIG_LK_PLATFORM_INIT",
        "CONFIG_LK_BOOT_APP_INIT",
        "CONFIG_LK_BOOT_DECISION_FUNC",
        "CONFIG_LK_BOOT_MENU_GATE_FUNC",
        "CONFIG_LK_BOOT_MENU_FUNC",
        "CONFIG_LK_NORMAL_BOOT_FUNC",
        "CONFIG_LK_RECOVERY_FUNC",
        "CONFIG_LK_FASTBOOT_FUNC",
        "CONFIG_LK_KERNEL_HANDOFF_FUNC",
        "CONFIG_DISP_INIT_FUNC",
        "CONFIG_DISP_POWER_FUNC",
        "CONFIG_DISP_VIDEO_PRINTF",
        "CONFIG_INPUT_KPD_INIT",
        "CONFIG_INPUT_KEY_READ",
        "CONFIG_INPUT_POWER_KEY",
        "CONFIG_POWER_PMIC_INIT",
        "CONFIG_POWER_PMIC_IO",
        "CONFIG_POWER_BATTERY_INIT",
        "CONFIG_POWER_CHARGER_DETECT",
        "CONFIG_POWER_CHARGER_HW_CTRL",
        "CONFIG_POWER_CHARGING_UI",
    ]
    for key in code_keys:
        va = parse_hex_or_int(cfg.get(key))
        if va is None:
            continue
        status = "OK"
        note = ""
        if not addr_space.contains_va(va):
            status = "INVALID"
            note = f"Outside image range [0x{addr_space.base_address:08x}, 0x{addr_space.end_address:08x})."
            res.errors.append(f"{key} (0x{va:08x}): {note}")
        else:
            fn = r.functions.get(va)
            if fn is not None:
                note = f"{fn.name} ({fn.isa.value}, {fn.name_confidence.value})"
            else:
                isa_chk = InstructionSet.AARCH64 if r.arch.architecture == Architecture.ARM64 else InstructionSet.THUMB
                raw = addr_space.read_bytes(va, 8)
                if raw and list(disasm.disasm_lite(raw, va, isa_chk, count=1)):
                    status = "WARNING"
                    note = "Decodable address, not a discovered function entry."
                    res.warnings.append(f"{key} (0x{va:08x}): {note}")
                else:
                    status = "INVALID"
                    note = "Invalid instruction bytes."
                    res.errors.append(f"{key} (0x{va:08x}): {note}")
        res.checked_addresses.append({"field": key, "address": f"0x{va:08x}", "status": status, "note": note})

    patch_ready = cfg.get("CONFIG_PATCH_READY")
    if patch_ready is False or (
        isinstance(patch_ready, str) and patch_ready.strip().lower() in ("n", "false", "0", "no")
    ):
        res.warnings.append(
            "No verified automatic patch integration plan is available for this image; "
            "analysis/config validation completed without applying a patch."
        )
        res.valid = len(res.errors) == 0
        return res

    auto_menu = bool(cfg.get("CONFIG_PATCH_AUTO_BOOT_MENU", True))
    patch_mode = str(cfg.get("CONFIG_PATCH_MODE", "vivid-ui")).lower()
    if patch_mode not in ("vivid-ui", "minimal"):
        res.errors.append(f"Invalid CONFIG_PATCH_MODE '{patch_mode}' (expected 'vivid-ui' or 'minimal').")

    ui_theme = str(cfg.get("CONFIG_PATCH_UI_THEME", DEFAULT_THEME)).lower()
    if patch_mode == "vivid-ui" and ui_theme not in VIVID_THEMES:
        res.errors.append(
            f"Invalid CONFIG_PATCH_UI_THEME '{ui_theme}' (available: {', '.join(sorted(VIVID_THEMES))})."
        )

    try:
        normalize_cert_bypass_mode(cfg.get("CONFIG_PATCH_CERT_BYPASS", "auto"))
    except CertBypassError as exc:
        res.errors.append(
            f"Invalid CONFIG_PATCH_CERT_BYPASS '{cfg.get('CONFIG_PATCH_CERT_BYPASS')}': {exc}"
        )

    if (
        not auto_menu
        and patch_mode == "vivid-ui"
        and str(cfg.get("CONFIG_PATCH_STRATEGY", "")) != "MODERN_TEXT_BOOT_MENU"
    ):
        res.valid = len(res.errors) == 0
        return res

    int_va = parse_hex_or_int(cfg.get("CONFIG_PATCH_INTEGRATION_ADDR"))
    orig_hex = cfg.get("CONFIG_PATCH_ORIGINAL_BYTES")
    repl_hex = cfg.get("CONFIG_PATCH_REPLACEMENT_BYTES")

    if int_va is None:
        res.errors.append("CONFIG_PATCH_INTEGRATION_ADDR is unset.")
    if not orig_hex or not isinstance(orig_hex, str):
        res.errors.append("CONFIG_PATCH_ORIGINAL_BYTES is unset.")
    if not repl_hex or not isinstance(repl_hex, str):
        res.errors.append("CONFIG_PATCH_REPLACEMENT_BYTES is unset.")
    if int_va is None or not orig_hex or not repl_hex:
        return res

    try:
        orig_bytes = bytes.fromhex(orig_hex.replace(" ", ""))
        repl_bytes = bytes.fromhex(repl_hex.replace(" ", ""))
    except ValueError as exc:
        res.errors.append(f"Invalid hex bytes in config: {exc}")
        return res

    if len(orig_bytes) == 0 or len(orig_bytes) != len(repl_bytes):
        res.errors.append(
            f"Patch byte length mismatch: original={len(orig_bytes)} B, replacement={len(repl_bytes)} B."
        )

    foff = addr_space.va_to_file_offset(int_va)
    if foff is None:
        res.errors.append(f"CONFIG_PATCH_INTEGRATION_ADDR 0x{int_va:08x} has no valid file offset.")
        return res
    res.patch_file_offset = foff

    containing_fn = _find_containing_function(session, int_va)
    if containing_fn is None:
        res.errors.append(f"0x{int_va:08x} is outside discovered functions; refusing to patch unknown region.")
        isa = _resolve_isa(cfg.get("CONFIG_PATCH_ISA"), r.arch.architecture)
    else:
        isa = containing_fn.isa
        cfg_isa = cfg.get("CONFIG_PATCH_ISA")
        if cfg_isa and _resolve_isa(cfg_isa, r.arch.architecture) != isa:
            res.errors.append(f"CONFIG_PATCH_ISA mismatch: config={cfg_isa}, function is {isa.value}.")
    res.patch_isa = isa

    if isa in (InstructionSet.ARM, InstructionSet.AARCH64) and (int_va & 3) != 0:
        res.errors.append(f"0x{int_va:08x} not 4-byte aligned for {isa.value}.")
    elif isa == InstructionSet.THUMB and (int_va & 1) != 0:
        res.errors.append(f"0x{int_va:08x} not 2-byte aligned for Thumb.")

    actual_bytes = addr_space.read_bytes(int_va, len(orig_bytes))
    if actual_bytes != orig_bytes:
        res.errors.append(
            f"Original bytes mismatch at 0x{int_va:08x}: expected {orig_bytes.hex()}, found {actual_bytes.hex() if actual_bytes else 'EOF'}."
        )

    if containing_fn is not None:
        fn_rows = session.disassemble_function(containing_fn.address, max_instructions=500)
        boundary_addrs = {int(row["address"], 16) for row in fn_rows}
        if int_va not in boundary_addrs:
            res.errors.append(f"0x{int_va:08x} is not an instruction boundary inside {containing_fn.name}.")

    orig_insns = disasm.disasm_range(orig_bytes, int_va, isa, detail=False)
    if not orig_insns or sum(i.size for i in orig_insns) != len(orig_bytes):
        res.errors.append(f"CONFIG_PATCH_ORIGINAL_BYTES ({orig_bytes.hex()}) failed {isa.value} decode.")
    else:
        res.decoded_original = "; ".join(f"{i.mnemonic} {i.op_str}".strip() for i in orig_insns)

    repl_insns = disasm.disasm_range(repl_bytes, int_va, isa, detail=False)
    if not repl_insns or sum(i.size for i in repl_insns) != len(repl_bytes):
        res.errors.append(f"CONFIG_PATCH_REPLACEMENT_BYTES ({repl_bytes.hex()}) failed {isa.value} decode.")
    else:
        res.decoded_replacement = "; ".join(f"{i.mnemonic} {i.op_str}".strip() for i in repl_insns)
        for ins in repl_insns:
            if ins.mnemonic in ("b", "b.w", "bl", "blx") or ins.mnemonic.startswith("b."):
                m = _BRANCH_TARGET_RE.search(ins.op_str)
                if m:
                    tgt = int(m.group(1), 0)
                    if not addr_space.contains_va(tgt):
                        res.errors.append(f"Replacement branch target 0x{tgt:08x} is out of image bounds.")

    occupied_ranges = [(int_va, int_va + len(orig_bytes))]
    for extra_index, prefix in enumerate(_EXTRA_PREFIXES):
        code_payload = extra_index != 1
        extra_addr = parse_hex_or_int(cfg.get(prefix + "ADDR"))
        if extra_addr is None:
            continue
        extra_orig_hash = cfg.get(prefix + "ORIGINAL_SHA256")
        extra_repl_hex = cfg.get(prefix + "REPLACEMENT_BYTES")
        extra_repl_hash = cfg.get(prefix + "REPLACEMENT_SHA256")
        extra_size = parse_hex_or_int(cfg.get(prefix + "SIZE"))
        extra_status = "OK"
        extra_note = ""
        if not addr_space.contains_va(extra_addr):
            res.errors.append(f"{prefix}ADDR 0x{extra_addr:08x} is outside the loaded image.")
            extra_status = "INVALID"
        if not isinstance(extra_orig_hash, str) or not extra_orig_hash:
            res.errors.append(f"{prefix}ORIGINAL_SHA256 is unset.")
            extra_status = "INVALID"
        if not isinstance(extra_repl_hex, str) or not extra_repl_hex:
            res.errors.append(f"{prefix}REPLACEMENT_BYTES is unset.")
            extra_status = "INVALID"
        if extra_size is None or extra_size <= 0:
            res.errors.append(f"{prefix}SIZE is unset or invalid.")
            extra_status = "INVALID"
        if extra_size is not None and extra_size > 0:
            for lo, hi in occupied_ranges:
                if extra_addr < hi and lo < extra_addr + extra_size:
                    res.errors.append(f"{prefix} region overlaps another patch region.")
                    extra_status = "INVALID"
                    break
        if (
            extra_status == "OK"
            and isinstance(extra_orig_hash, str)
            and isinstance(extra_repl_hex, str)
            and isinstance(extra_repl_hash, str)
            and extra_size is not None
        ):
            orig_extra = addr_space.read_bytes(extra_addr, extra_size)
            if orig_extra is None:
                res.errors.append(f"Cannot read {extra_size} original bytes at extra address 0x{extra_addr:08x}.")
                extra_status = "INVALID"
            elif hashlib.sha256(orig_extra).hexdigest().lower() != extra_orig_hash.lower():
                res.errors.append(
                    f"Extra region original SHA-256 mismatch at 0x{extra_addr:08x}: expected {extra_orig_hash[:16]}..., "
                    f"found {hashlib.sha256(orig_extra).hexdigest()[:16]}..."
                )
                extra_status = "INVALID"
            try:
                extra_repl = bytes.fromhex(extra_repl_hex.replace(" ", ""))
            except ValueError as exc:
                res.errors.append(f"Invalid {prefix}REPLACEMENT_BYTES hex: {exc}")
                extra_repl = b""
                extra_status = "INVALID"
            if extra_repl:
                if len(extra_repl) != extra_size:
                    res.errors.append(
                        f"Extra region length mismatch: configured size={extra_size}, replacement={len(extra_repl)} B."
                    )
                    extra_status = "INVALID"
                if hashlib.sha256(extra_repl).hexdigest().lower() != extra_repl_hash.lower():
                    res.errors.append(f"{prefix}REPLACEMENT_SHA256 does not match replacement bytes.")
                    extra_status = "INVALID"
                if code_payload:
                    first_ins = disasm.disasm_range(extra_repl[:4], extra_addr, InstructionSet.THUMB, detail=False, count=1)
                    if not first_ins or first_ins[0].size not in (2, 4):
                        res.errors.append("Extra region replacement payload does not start with a decodable Thumb instruction.")
                        extra_status = "INVALID"
                    else:
                        extra_note = (
                            f"{extra_size} B cave payload, first instruction `{first_ins[0].mnemonic} {first_ins[0].op_str}`"
                        )
                else:
                    extra_note = f"{extra_size} B UI data table region"
        occupied_ranges.append((extra_addr, extra_addr + (extra_size or 0)))
        res.checked_addresses.append(
            {
                "field": prefix + "ADDR",
                "address": f"0x{extra_addr:08x}",
                "status": extra_status,
                "note": extra_note,
            }
        )

    if config_bool(cfg.get("CONFIG_PATCH_DISABLE_ORANGE_WARNING", False)):
        warning_status = "OK"
        warning_note = ""
        warning_addr = parse_hex_or_int(cfg.get("CONFIG_PATCH_ORANGE_WARNING_ADDR"))
        if warning_addr is None:
            warning_patch, warning_error = discover_orange_state_warning_patch(session)
            if warning_patch is None:
                res.errors.append(f"CONFIG_PATCH_DISABLE_ORANGE_WARNING requested but could not be applied: {warning_error}")
                warning_status = "INVALID"
                warning_note = str(warning_error)
            else:
                warning_addr = warning_patch.address
                warning_note = f"{warning_patch.function_name}; {', '.join(warning_patch.evidence)}"
                if any(warning_addr < hi and lo < warning_addr + warning_patch.size for lo, hi in occupied_ranges):
                    res.errors.append("CONFIG_PATCH_ORANGE_WARNING region overlaps another patch region.")
                    warning_status = "INVALID"
        else:
            warning_size = parse_hex_or_int(cfg.get("CONFIG_PATCH_ORANGE_WARNING_SIZE"))
            warning_foff = parse_hex_or_int(cfg.get("CONFIG_PATCH_ORANGE_WARNING_FILE_OFFSET"))
            warning_orig_hash = cfg.get("CONFIG_PATCH_ORANGE_WARNING_ORIGINAL_SHA256")
            warning_repl_hex = cfg.get("CONFIG_PATCH_ORANGE_WARNING_REPLACEMENT_BYTES")
            warning_repl_hash = cfg.get("CONFIG_PATCH_ORANGE_WARNING_REPLACEMENT_SHA256")
            warning_fn = r.functions.get(warning_addr)
            if warning_fn is None or warning_fn.isa != InstructionSet.THUMB:
                res.errors.append(f"CONFIG_PATCH_ORANGE_WARNING_ADDR 0x{warning_addr:08x} is not a verified Thumb function entry.")
                warning_status = "INVALID"
            if warning_size != ORANGE_WARNING_SIZE:
                res.errors.append(f"CONFIG_PATCH_ORANGE_WARNING_SIZE must be {ORANGE_WARNING_SIZE} B.")
                warning_status = "INVALID"
            expected_foff = addr_space.va_to_file_offset(warning_addr)
            if expected_foff is None:
                res.errors.append(f"CONFIG_PATCH_ORANGE_WARNING_ADDR 0x{warning_addr:08x} has no valid file offset.")
                warning_status = "INVALID"
            elif warning_foff is not None and warning_foff != expected_foff:
                res.errors.append(
                    f"CONFIG_PATCH_ORANGE_WARNING_FILE_OFFSET mismatch: config=0x{warning_foff:x}, expected=0x{expected_foff:x}."
                )
                warning_status = "INVALID"
            if warning_size is not None and warning_size > 0:
                if any(warning_addr < hi and lo < warning_addr + warning_size for lo, hi in occupied_ranges):
                    res.errors.append("CONFIG_PATCH_ORANGE_WARNING region overlaps another patch region.")
                    warning_status = "INVALID"
            if warning_status == "OK":
                orig_warning = addr_space.read_bytes(warning_addr, ORANGE_WARNING_SIZE)
                if orig_warning is None:
                    res.errors.append("Cannot read orange state warning function entry bytes.")
                    warning_status = "INVALID"
                else:
                    if not isinstance(warning_orig_hash, str) or hashlib.sha256(orig_warning).hexdigest().lower() != warning_orig_hash.lower():
                        res.errors.append("CONFIG_PATCH_ORANGE_WARNING_ORIGINAL_SHA256 does not match the target function entry.")
                        warning_status = "INVALID"
                    try:
                        warning_repl = bytes.fromhex(str(warning_repl_hex).replace(" ", "")) if isinstance(warning_repl_hex, str) else b""
                    except ValueError:
                        warning_repl = b""
                    if warning_repl != ORANGE_WARNING_REPLACEMENT:
                        res.errors.append("CONFIG_PATCH_ORANGE_WARNING_REPLACEMENT_BYTES must be the verified return-zero Thumb stub.")
                        warning_status = "INVALID"
                    elif not isinstance(warning_repl_hash, str) or hashlib.sha256(warning_repl).hexdigest().lower() != warning_repl_hash.lower():
                        res.errors.append("CONFIG_PATCH_ORANGE_WARNING_REPLACEMENT_SHA256 does not match replacement bytes.")
                        warning_status = "INVALID"
                    if warning_status == "OK" and warning_fn is not None:
                        warning_note = f"{warning_fn.name}; return-zero stub at function entry"
        if warning_addr is not None:
            res.checked_addresses.append(
                {
                    "field": "CONFIG_PATCH_ORANGE_WARNING_ADDR",
                    "address": f"0x{warning_addr:08x}",
                    "status": warning_status,
                    "note": warning_note,
                }
            )

    res.valid = len(res.errors) == 0
    return res
