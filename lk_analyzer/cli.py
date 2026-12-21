from __future__ import annotations

import argparse
from pathlib import Path
from typing import List, Optional

from . import __version__
from .boot_warning import config_bool
from .cert_bypass import (
    CertBypassError,
    normalize_cert_bypass_mode,
    summarize_certificates,
)
from .config_manager import (
    apply_plan_to_config,
    generate_kconfig,
    load_kconfig,
    save_kconfig,
    validate_kconfig_against_binary,
)
from .device_info import detect_device_identity
from .engine import AnalysisSession, LKAnalysisEngine
from .exporters import (
    export_ghidra_script,
    export_markdown_report,
    export_phase2_markdown,
)
from .integration_planner import plan_boot_menu_integration
from .themes import DEFAULT_THEME
from .patcher import (
    PatchExecutionResult,
    apply_safe_patch,
    export_patch_report_md,
)
from .ui_patcher import (
    VIVID_THEMES,
    UIPatchResult,
    apply_vivid_ui_patch,
    export_ui_patch_report_md,
)


def _fmt_addr(val: Optional[int]) -> str:
    return f"0x{val:08x}" if val is not None else "UNKNOWN"


def _print_themes() -> None:
    print("=" * 78)
    print(" Available LK Boot Menu UI Theme")
    print("=" * 78)
    for name, pal in sorted(VIVID_THEMES.items()):
        print(f"  {name:<10} : {pal.description}")
    print("=" * 78)


def _print_disasm(session: AnalysisSession, addr: int, count: int = 140) -> None:
    fn = session.report.functions.get(addr)
    if fn is None:
        print(f"No discovered function starts at 0x{addr:08x}.")
        return
    rows = session.disassemble_function(addr, max_instructions=count)
    print(f"\n=== {fn.name} @ 0x{fn.address:08x}..0x{fn.end_address:08x} ({fn.isa.value}, {fn.name_confidence.value}) ===")
    print(f"Callers: {', '.join(f'0x{c:08x}' for c in fn.callers) or 'None'}")
    print(f"Callees: {', '.join(f'0x{c:08x}' for c in fn.callees) or 'None'}")
    for row in rows:
        ann = f"  ; {row['annotation']}" if row["annotation"] else ""
        print(f"  {row['address']}  {row['bytes']:<10} {row['mnemonic']:<9} {row['operands']:<28}{ann}")


def _print_search(session: AnalysisSession, query: str) -> None:
    q = query.strip().lower()
    fn_hits = [
        fn
        for fn in session.report.functions.values()
        if q in fn.name.lower()
        or q in f"0x{fn.address:08x}"
        or any(q in s.lower() for s in fn.string_refs)
    ]
    print(f"\n=== Matching Functions ({len(fn_hits)}) ===")
    for fn in sorted(fn_hits, key=lambda x: x.address)[:40]:
        print(f"  0x{fn.address:08x}  {fn.isa.value:<7} {fn.name:<36} [{fn.name_confidence.value}]")

    str_hits = [se for se in session.report.strings if q in se.value.lower()]
    print(f"\n=== Matching Strings ({len(str_hits)}) ===")
    for se in str_hits[:40]:
        refs = ", ".join(f"0x{a:08x}" for a in se.xref_functions[:4]) or "no-xref"
        txt = se.value.replace("\r", "").replace("\n", "\\n")[:90]
        print(f"  0x{se.vaddr:08x}  [{refs}]  \"{txt}\"")


def _print_cert_bypass(cb: Optional[dict]) -> None:
    if not cb:
        return
    status = str(cb.get("status", "unknown"))
    req = cb.get("requested_mode", "auto")
    mode = cb.get("effective_mode") or "-"
    if cb.get("applied"):
        parts = []
        for e in cb.get("entries", []):
            if e.get("status") == "bypassed":
                parts.append(
                    f"partition={e.get('partition')} cert2 {e.get('original_cert2_size')}->{e.get('new_cert2_size')} B"
                )
        print(
            f"  CERT2       : BYPASSED ({mode}) | {'; '.join(parts)} "
            f"| image {cb.get('original_size', 0):,}->{cb.get('new_size', 0):,} B ({cb.get('size_delta', 0):+,} B) "
            f"| structure_verified={cb.get('structure_verified')}"
        )
        return
    print(f"  CERT2       : NOT APPLIED (status={status}, requested={req}, mode={mode})")
    for note in (cb.get("notes") or [])[:2]:
        print(f"                {note}")


def _print_boot_warning(bw: Optional[dict]) -> None:
    if not bw:
        return
    print(
        f"  ORANGE WARN : DISABLED @ {bw.get('address')} (file off {bw.get('file_offset')}, "
        f"{bw.get('original_bytes')} -> {bw.get('replacement_bytes')})"
    )


def _print_minimal_patch(res: PatchExecutionResult) -> None:
    print(f"  PATCH SITE  : {_fmt_addr(res.integration_address)} (file off 0x{res.file_offset:x}, {res.isa.value if res.isa else 'UNKNOWN'})")
    print(f"  BYTES       : {res.original_bytes_hex} -> {res.replacement_bytes_hex} ({res.changed_byte_count} B)")
    if res.before_disassembly and res.after_disassembly:
        b_row = next((r for r in res.before_disassembly if res.integration_address and int(r["address"], 16) == res.integration_address), None)
        a_row = next((r for r in res.after_disassembly if res.integration_address and int(r["address"], 16) == res.integration_address), None)
        if b_row and a_row:
            print(f"  BEFORE      : {b_row['address']}  {b_row['mnemonic']} {b_row['operands']}")
            print(f"  AFTER       : {a_row['address']}  {a_row['mnemonic']} {a_row['operands']}")
    for er in res.extra_regions:
        print(
            f"  EXTRA       : {er['name']} @ {er['address']} (file off {er['file_offset']}, {er['size']} B, "
            f"SHA-256 {er['replacement_sha256'][:16]}...)"
        )
    _print_boot_warning(res.boot_warning)
    _print_cert_bypass(res.cert_bypass)
    passed = sum(1 for c in res.post_checks if c["passed"])
    print(f"  CHECKS      : {passed}/{len(res.post_checks)} PASSED")
    if not res.dry_run and res.output_path:
        print(f"  BACKUP      : {res.backup_path}")
        print(f"  OUTPUT      : {res.output_path} ({res.patched_size:,} B, SHA-256 {res.patched_sha256[:16]}...)")
    for w in res.warnings:
        print(f"  WARNING     : {w}")
    for e in res.errors:
        print(f"  ERROR       : {e}")


def _print_ui_patch(res: UIPatchResult) -> None:
    print(f"  THEME       : {res.theme} | auto_menu={res.auto_boot_menu}")
    print(f"  UI CODE     : {res.code_bytes_used}/{res.code_bytes_available} B in-place (zero size growth)")
    _print_boot_warning(res.boot_warning)
    _print_cert_bypass(res.cert_bypass)
    passed = sum(1 for c in res.verification_checks if c["passed"])
    print(f"  CHECKS      : {passed}/{len(res.verification_checks)} PASSED")
    if not res.dry_run and res.output_path:
        print(f"  BACKUP      : {res.backup_path}")
        print(f"  OUTPUT      : {res.output_path} ({res.patched_size:,} B, SHA-256 {res.patched_sha256[:16]}...)")
    for w in res.warnings:
        print(f"  WARNING     : {w}")
    for e in res.errors:
        print(f"  ERROR       : {e}")


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="lk-analyzer",
        description="Universal MediaTek LK Boot Menu Analyzer & Patcher — One-Command Kernel-Style CLI",
    )
    parser.add_argument("binary", nargs="?", help="Path to MediaTek LK binary (e.g. lk.bin)")
    parser.add_argument("--mode", choices=("vivid-ui", "minimal"), default=None, help="Patch mode (default: vivid-ui, or from lk.config)")
    parser.add_argument("--theme", choices=sorted(VIVID_THEMES.keys()), default=None, help=f"UI theme preset (default: {DEFAULT_THEME})")
    parser.add_argument("--no-auto-menu", action="store_true", help="Keep hardware key trigger instead of auto-entering boot menu")
    parser.add_argument(
        "--disable-orange-warning",
        action="store_true",
        help="Explicitly disable only the orange-state unlocked bootloader warning screen (off by default; does not change verified-boot state reported to Android)",
    )
    parser.add_argument(
        "--cert-bypass",
        choices=("auto", "override", "wrap", "off"),
        default=None,
        help=(
            "Cert2 secure-boot hash bypass for the patched LK image "
            "(default: auto -> override when cert2 certificate partitions exist; off disables)"
        ),
    )
    parser.add_argument("--config", help="Load & validate an existing kernel-style Kconfig file (e.g. lk.config)")
    parser.add_argument("--device", help="Device name used for the generated Kconfig filename and metadata (e.g. \"REALME C21\")")
    parser.add_argument(
        "--save-config",
        default=None,
        help="Path to save generated Kconfig file (default: <device_slug>.config from analyzed device identity)",
    )
    parser.add_argument("-o", "--output", help="Output patched LK binary path")
    parser.add_argument("--backup-dir", default="output/backups", help="Backup directory for original binary")
    parser.add_argument("--report-dir", default="reports", help="Directory for Markdown/text reports")
    parser.add_argument("--dry-run", action="store_true", help="Analyze, generate Kconfig, and validate without writing patched binary")
    parser.add_argument("--analyze-only", action="store_true", help="Run analysis and generate lk.config only (no patch)")
    parser.add_argument("--part", type=int, default=None, help="Select MKIMG part index for multi-part images")
    parser.add_argument("--symbols", help="Optional external Ghidra/IDA symbols file (.csv or .json)")
    parser.add_argument("--uart-log", help="Optional UART boot log")
    parser.add_argument("--export-ghidra", help="Optional Ghidra Python script output path")
    parser.add_argument("--themes", action="store_true", help="List the available UI theme and exit")
    parser.add_argument("--disasm", help="Disassemble a specific function hex VA and exit")
    parser.add_argument("--search", help="Search functions and strings and exit")

    args = parser.parse_args(argv)

    if args.themes:
        _print_themes()
        return 0

    if not args.binary:
        parser.print_help()
        return 1

    print("=" * 78)
    print(f" MediaTek LK Boot Menu Builder v{__version__}")
    print("=" * 78)

    engine = LKAnalysisEngine()
    print(f"  [1/5] ANALYZE   {args.binary}")
    session = engine.analyze(
        file_path=args.binary,
        part_index=args.part,
        external_symbols_path=args.symbols,
        uart_log_path=args.uart_log,
        reconstruct_phase2=True,
    )

    r = session.report
    c = r.container
    a = r.arch
    b = r.base_info
    recon = r.boot_flow_reconstruction
    if r.soc_hints:
        extra = f" (+{len(r.soc_hints) - 1} hints)" if len(r.soc_hints) > 1 else ""
        soc = f"{r.soc_hints[0]}{extra}"
    else:
        soc = "UNKNOWN"
    print(
        f"                  format={c.image_format.value} | arch={a.architecture.value}/{a.instruction_set.value} "
        f"| soc={soc} | base={_fmt_addr(b.base_address)} [{b.base_confidence.value}]"
    )
    print(
        f"                  funcs={r.stats['total_functions']} | strings={r.stats['total_strings']} "
        f"| xrefs={r.stats['total_xrefs']} | sha256={c.sha256[:16]}..."
    )
    device = detect_device_identity(r, args.device)
    print(
        f"                  device={device.display_name} | slug={device.slug} "
        f"| project={device.project or 'UNKNOWN'} | build={device.build_version or 'UNKNOWN'}"
    )
    cert_parts = [p.name for p in c.mkimg_parts if "cert" in p.name.lower()]
    if cert_parts:
        print(
            f"                  SECURITY: image contains signed certificate partitions ({', '.join(cert_parts)}); "
            f"a cert2 hash bypass is applied to the patched partition by default (--cert-bypass auto|override|wrap|off)"
        )
    print(f"                  CERT2: {summarize_certificates(session.loaded.raw_bytes)}")

    if args.disasm:
        _print_disasm(session, int(args.disasm, 0))
        return 0

    if args.search:
        _print_search(session, args.search)
        return 0

    if recon is not None:
        bm = recon.boot_mode_var
        print(
            f"  [2/5] BOOTFLOW  decision={_fmt_addr(recon.boot_decision_function)} "
            f"| gate={_fmt_addr(recon.boot_menu_gate_function)} "
            f"| menu={_fmt_addr(recon.built_in_boot_menu_function)} "
            f"| g_boot_mode={_fmt_addr(bm.variable_address)} [{bm.confidence.value}]"
        )
    else:
        print("  [2/5] BOOTFLOW  unavailable")

    save_target: Optional[str] = args.save_config
    if args.config:
        plan = plan_boot_menu_integration(session)
        cfg = load_kconfig(args.config)
        cfg_path = str(Path(args.config).resolve())
        if args.mode is not None:
            cfg["CONFIG_PATCH_MODE"] = args.mode
        if args.theme is not None:
            cfg["CONFIG_PATCH_UI_THEME"] = args.theme
        if args.no_auto_menu:
            cfg["CONFIG_PATCH_AUTO_BOOT_MENU"] = False
        if args.disable_orange_warning:
            cfg["CONFIG_PATCH_DISABLE_ORANGE_WARNING"] = True
        elif "CONFIG_PATCH_DISABLE_ORANGE_WARNING" not in cfg:
            cfg["CONFIG_PATCH_DISABLE_ORANGE_WARNING"] = False
        if args.cert_bypass is not None:
            cfg["CONFIG_PATCH_CERT_BYPASS"] = args.cert_bypass
        elif "CONFIG_PATCH_CERT_BYPASS" not in cfg:
            cfg["CONFIG_PATCH_CERT_BYPASS"] = "auto"
        if str(cfg.get("CONFIG_PATCH_STRATEGY", "")) == "MODERN_TEXT_BOOT_MENU":
            cfg_mode = str(cfg.get("CONFIG_PATCH_MODE", "vivid-ui")).lower()
            cfg_theme = str(cfg.get("CONFIG_PATCH_UI_THEME", DEFAULT_THEME)).lower()
            plan = plan_boot_menu_integration(session, patch_mode=cfg_mode, ui_theme=cfg_theme)
            apply_plan_to_config(cfg, plan)
    else:
        desired_mode = args.mode or "vivid-ui"
        desired_theme = args.theme or DEFAULT_THEME
        desired_cert_bypass = args.cert_bypass or "auto"
        plan = plan_boot_menu_integration(session, patch_mode=desired_mode, ui_theme=desired_theme)
        cfg = generate_kconfig(
            session=session,
            plan=plan,
            patch_mode=desired_mode,
            ui_theme=desired_theme,
            auto_boot_menu=(not args.no_auto_menu),
            device_identity=device,
            cert_bypass_mode=desired_cert_bypass,
            disable_orange_warning=bool(args.disable_orange_warning),
        )
        if save_target is None:
            save_target = device.config_filename
        cfg_path = save_kconfig(cfg, save_target)

    try:
        cert_bypass_mode = normalize_cert_bypass_mode(cfg.get("CONFIG_PATCH_CERT_BYPASS", "auto"))
    except CertBypassError:
        cert_bypass_mode = "auto"
    disable_orange_warning = bool(args.disable_orange_warning) or config_bool(
        cfg.get("CONFIG_PATCH_DISABLE_ORANGE_WARNING", False)
    )

    val = validate_kconfig_against_binary(cfg, session)
    cfg["CONFIG_PATCH_VERIFIED"] = val.valid
    if not args.config and save_target is not None:
        save_kconfig(cfg, save_target)

    ok_addrs = sum(1 for item in val.checked_addresses if item["status"] == "OK")
    print(
        f"  [3/5] KCONFIG   {cfg_path} "
        f"({'VALID' if val.valid else 'INVALID'}, {ok_addrs}/{len(val.checked_addresses)} addresses OK)"
    )
    for err in val.errors:
        print(f"                  ERROR: {err}")

    rep_dir = Path(args.report_dir)
    export_markdown_report(r, str(rep_dir / "lk_analysis.md"))
    if recon is not None:
        export_phase2_markdown(r, str(rep_dir / "lk_bootflow.md"))
    if args.export_ghidra:
        export_ghidra_script(r, args.export_ghidra)

    if args.analyze_only:
        print("  [4/5] PATCH     skipped (--analyze-only)")
        print("  [5/5] VERIFY    read-only analysis complete")
        print("=" * 78)
        return 0 if val.valid else 2

    if not val.valid:
        print("  [4/5] PATCH     ABORTED — Kconfig validation failed.")
        print("=" * 78)
        return 2

    patch_ready = cfg.get("CONFIG_PATCH_READY")
    if patch_ready is False or (
        isinstance(patch_ready, str) and patch_ready.strip().lower() in ("n", "false", "0", "no")
    ):
        print("  [4/5] PATCH     skipped (no verified safe executable donor region available)")
        print("  [5/5] VERIFY    analysis and configuration complete; refusing to overwrite unverified code")
        print("=" * 78)
        return 2

    patch_mode = str(cfg.get("CONFIG_PATCH_MODE", "vivid-ui")).lower()
    theme_name = str(cfg.get("CONFIG_PATCH_UI_THEME", DEFAULT_THEME)).lower()
    auto_menu = bool(cfg.get("CONFIG_PATCH_AUTO_BOOT_MENU", True))

    if args.output:
        out_bin = args.output
    else:
        stem = Path(args.binary).stem
        suffix = f"vivid_{theme_name}" if patch_mode == "vivid-ui" else "minimal"
        out_bin = str(Path("output") / f"{stem}_{suffix}.bin")

    action_lbl = "DRY-RUN" if args.dry_run else "PATCH"
    print(
        f"  [4/5] {action_lbl:<9} mode={patch_mode} | theme={theme_name} | auto_menu={auto_menu} "
        f"| cert_bypass={cert_bypass_mode} | orange_warning={'disabled' if disable_orange_warning else 'enabled'}"
    )

    strategy = str(cfg.get("CONFIG_PATCH_STRATEGY", ""))
    legacy_vivid = patch_mode == "vivid-ui" and strategy != "MODERN_TEXT_BOOT_MENU"
    if legacy_vivid:
        ui_res = apply_vivid_ui_patch(
            session=session,
            theme_name=theme_name,
            output_path=None if args.dry_run else out_bin,
            backup_dir=args.backup_dir,
            include_auto_menu_trigger=auto_menu,
            dry_run=args.dry_run,
            cert_bypass_mode=cert_bypass_mode,
            disable_orange_warning=bool(disable_orange_warning),
            warning_config=cfg,
        )
        export_ui_patch_report_md(ui_res, str(rep_dir / "lk_patch_report.md"))
        print(f"  [5/5] VERIFY    {'STATIC VALIDATION PASSED' if ui_res.success else 'FAILED'} (hardware boot test required)")
        _print_ui_patch(ui_res)
        print("=" * 78)
        return 0 if ui_res.success else 2

    pat_res = apply_safe_patch(
        session=session,
        config=cfg,
        output_path=None if args.dry_run else out_bin,
        backup_dir=args.backup_dir,
        dry_run=args.dry_run,
        cert_bypass_mode=cert_bypass_mode,
        disable_orange_warning=bool(disable_orange_warning),
    )
    export_patch_report_md(pat_res, str(rep_dir / "lk_patch_report.md"))
    print(f"  [5/5] VERIFY    {'STATIC VALIDATION PASSED' if pat_res.success else 'FAILED'} (hardware boot test required)")
    _print_minimal_patch(pat_res)
    print("=" * 78)
    return 0 if pat_res.success else 2


if __name__ == "__main__":
    raise SystemExit(main())
