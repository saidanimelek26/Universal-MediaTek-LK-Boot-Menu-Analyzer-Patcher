from __future__ import annotations

import pprint
from pathlib import Path

from .models import AnalysisReport, ConfidenceLevel, InstructionSet


def export_markdown_report(report: AnalysisReport, output_path: str) -> str:

    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)

    c = report.container
    a = report.arch
    b = report.base_info
    lk = b.linker_symbols

    def _hex(v: int | None) -> str:
        return f"`0x{v:08x}`" if v is not None else "`UNKNOWN`"

    lines = [
        "# MediaTek LK Phase One Binary Analysis Report",
        "",
        f"- **Tool Version:** `{report.tool_version}` ({report.phase})",
        f"- **Status:** `{report.analysis_status}` — **Target binary modified:** `False` (strict read-only)",
        f"- **Timestamp (UTC):** `{report.timestamp_utc}`",
        "",
        "## 1. Binary & Container Identity",
        "",
        f"- **File:** `{c.file_path}`",
        f"- **File Size:** `{c.file_size:,}` bytes (`0x{c.file_size:x}`)",
        f"- **SHA-256:** `{c.sha256}`",
        f"- **MD5:** `{c.md5}`",
        f"- **Container Format:** `{c.image_format.value}`",
        f"- **Active Payload Offset / Size:** `0x{c.payload_offset:x}` / `{c.payload_size:,}` bytes (`0x{c.payload_size:x}`)",
        f"- **Detected SoC Hints:** {', '.join(f'`{s}`' for s in report.soc_hints) or '_None detected_'}",
        f"- **Footers / Wrappers:** {', '.join(c.footers) or '_None_'}",
        "",
    ]

    if c.mkimg_parts:
        lines += [
            "### MKIMG Container Parts",
            "",
            "| # | Name | Header Offset | Payload Offset | Payload Size | Load Addr | Extended | Active |",
            "|---|---|---|---|---|---|---|---|",
        ]
        for p in c.mkimg_parts:
            active = "YES" if p.index == c.selected_part_index else ""
            lines.append(
                f"| {p.index} | `{p.name}` | `0x{p.header_offset:x}` | `0x{p.payload_offset:x}` | "
                f"`0x{p.payload_size:x}` | {_hex(p.load_address)} | {p.is_extended} | {active} |"
            )
        lines.append("")

    lines += [
        "## 2. Architecture & Addressing",
        "",
        f"- **CPU Architecture:** `{a.architecture.value}` (**{a.confidence.value}**)",
        f"- **Instruction Set:** `{a.instruction_set.value}` (ARM score `{a.arm_instruction_score:.2f}`, Thumb score `{a.thumb_instruction_score:.2f}`, AArch64 score `{a.arm64_instruction_score:.2f}`)",
        f"- **Base Address:** {_hex(b.base_address)} (**{b.base_confidence.value}**)",
        f"- **Load Address:** {_hex(b.load_address)} (**{b.load_confidence.value}**)",
        f"- **Entry Point:** {_hex(b.entry_point)} (**{b.entry_confidence.value}**)",
        f"- **Linker Symbols (`crt0`/ELF):** `__code_start`={_hex(lk.code_start)}, `__data_start`={_hex(lk.data_start)}, `__data_end`={_hex(lk.data_end)}, `__bss_start`={_hex(lk.bss_start)}, `__bss_end`={_hex(lk.bss_end)}, `kmain`={_hex(lk.kmain_addr)} (**{lk.confidence.value}**)",
        "",
        "### Memory & Binary Regions",
        "",
        "| Region | Kind | Start VA | End VA | File Offset | Size | Confidence | Notes |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for r in report.regions:
        fo = f"`0x{r.file_offset:x}`" if r.file_offset is not None else "N/A (RAM)"
        lines.append(
            f"| `{r.name}` | `{r.kind.value}` | `0x{r.vaddr:08x}` | `0x{r.vaddr + r.size:08x}` | "
            f"{fo} | `0x{r.size:x}` | **{r.confidence.value}** | {r.notes} |"
        )
    lines.append("")

    if report.app_descriptors:
        lines += [
            "## 3. Discovered LK `APP_START` Descriptors",
            "",
            "| App Name | Table VA | `init` Function | `entry` Function | Flags | Confidence |",
            "|---|---|---|---|---|---|",
        ]
        for app in report.app_descriptors:
            init_s = f"`0x{app.init_func:08x}` ({'Thumb' if app.init_is_thumb else 'ARM'})" if app.init_func else "`NULL`"
            ent_s = f"`0x{app.entry_func:08x}` ({'Thumb' if app.entry_is_thumb else 'ARM'})" if app.entry_func else "`NULL`"
            lines.append(
                f"| `{app.name}` | `0x{app.table_vaddr:08x}` | {init_s} | {ent_s} | `0x{app.flags:x}` | **{app.confidence.value}** |"
            )
        lines.append("")

    lines += [
        "## 4. Reconstructed Boot Execution Flow",
        "",
        "| Boot Stage | Role | Address | Function Name | Confidence | Immediate Callees (Sample) |",
        "|---|---|---|---|---|---|",
    ]
    for step in report.boot_flow:
        callees = ", ".join(step.next_targets[:4]) if step.next_targets else "-"
        lines.append(
            f"| {step.stage} | `{step.role}` | {_hex(step.address)} | `{step.function_name}` | "
            f"**{step.confidence.value}** | {callees} |"
        )
    lines.append("")

    lines += [
        "## 5. LK Subsystem Findings (Confirmed vs Inferred vs Unknown)",
        "",
        "| Category | Role | Address | ISA | Function | Confidence | Top Evidence |",
        "|---|---|---|---|---|---|---|",
    ]
    for f in report.subsystem_findings:
        isa_s = f.isa.value if f.isa else "-"
        fn_s = f"`{f.function_name}`" if f.function_name else "`UNKNOWN`"
        ev_raw = f.evidence[0].detail if f.evidence else f.summary
        ev_s = ev_raw.replace("\r", "").replace("\n", "\\n").replace("|", "\\|")[:100]
        lines.append(
            f"| `{f.category.value}` | `{f.role}` | {_hex(f.address)} | {isa_s} | {fn_s} | **{f.confidence.value}** | {ev_s} |"
        )
    lines.append("")

    disp = report.display_input_assessment
    chg = report.charging_assessment
    hw_chg = chg.get("hardware_charging", {})
    ui_chg = chg.get("visual_charging_ui_only", {})

    lines += [
        "## 6. Display & Input Readiness Summary",
        "",
        f"- **Display Init Found:** `{disp.get('display_init_found')}` (`{disp.get('display_init_confidence')}`)",
        f"- **Display Power / Framebuffer Helpers Found:** `{disp.get('display_power_or_fb_found')}`",
        f"- **Framebuffer Text Renderer (`video_printf`) Found:** `{disp.get('text_renderer_found')}`",
        f"- **Built-in MTK Boot Menu Present:** `{disp.get('built_in_boot_menu_present')}`",
        f"- **Keypad Init / Key Detect Found:** `{disp.get('keypad_init_found')}` / `{disp.get('key_detect_found')}`",
        f"- **Notes:** {disp.get('notes', '')}",
        "",
        "## 7. Charging & PMIC Hardware vs UI Assessment",
        "",
        "### Hardware Charging Infrastructure (`CHARGING_HW`)",
        f"- **PMIC Init / Interface Found:** `{hw_chg.get('pmic_init_found')}` (`{hw_chg.get('pmic_confidence')}`)",
        f"- **Battery Init / Voltage Sensing Found:** `{hw_chg.get('battery_init_found')}` (`{hw_chg.get('battery_confidence')}`)",
        f"- **Charger Type Detection Found:** `{hw_chg.get('charger_detection_found')}`",
        f"- **Charger HW Register Control Found:** `{hw_chg.get('charger_hw_control_found')}`",
        f"- **KPOC / CLV Power-Off Charging Strings Detected:** `{hw_chg.get('kpoc_or_clv_strings_detected')}`",
        "",
        "### Visual Charging UI Only (`CHARGING_UI`)",
        f"- **Charging / Logo Display Routine Found:** `{ui_chg.get('charging_display_ui_found')}` (`{ui_chg.get('charging_display_confidence')}`)",
        f"- **Warning:** {ui_chg.get('warning', '')}",
        "",
        "## 8. Embedded Source File Paths Detected",
        "",
    ]
    if report.source_files:
        for sf in report.source_files[:60]:
            lines.append(f"- `{sf}`")
    else:
        lines.append("- _No embedded source file paths detected._")

    if report.warnings:
        lines += ["", "## 9. Analysis Warnings", ""]
        for w in report.warnings:
            lines.append(f"- {w}")

    lines += [
        "",
        "---",
        "_Read-only static analysis. No LK binary modifications or patches have been applied._",
    ]
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return str(out.resolve())


def export_phase2_markdown(report: AnalysisReport, output_path: str) -> str:
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    recon = report.boot_flow_reconstruction
    if recon is None:
        raise ValueError("Phase 2 boot-flow reconstruction has not been executed on this report.")

    def _hex(v: int | None) -> str:
        return f"`0x{v:08x}`" if v is not None else "`UNKNOWN`"

    bm = recon.boot_mode_var
    lines = [
        "# MediaTek LK Phase Two: Boot Flow Reconstruction & Integration Analysis",
        "",
        f"- **Target Binary:** `{report.container.file_path}`",
        f"- **SHA-256:** `{report.container.sha256}` (read-only, untouched)",
        f"- **Architecture / ISA:** `{report.arch.architecture.value}` / `{report.arch.instruction_set.value}`",
        f"- **Base Address:** {_hex(report.base_info.base_address)} (**{report.base_info.base_confidence.value}**)",
        f"- **Summary:** {recon.summary}",
        "",
        "## 1. Visual Execution Flow",
        "",
        recon.mermaid_diagram,
        "",
        "```text",
        recon.ascii_diagram,
        "```",
        "",
        "## 2. Boot Mode State Variable (`g_boot_mode`)",
        "",
        f"- **GOT / Reference Address:** {_hex(bm.ref_address)}",
        f"- **Resolved Variable Address:** {_hex(bm.variable_address)} (**{bm.confidence.value}**)",
        f"- **Mode Values:** `NORMAL={bm.normal_value}`, `RECOVERY={bm.recovery_value}`, `FASTBOOT={bm.fastboot_value}`, `DOWNLOAD={bm.download_value}`",
        f"- **Writer Functions:** {', '.join(f'`0x{a:08x}`' for a in bm.writer_functions) or '_None_'}",
        f"- **Reader Functions:** {', '.join(f'`0x{a:08x}`' for a in bm.reader_functions) or '_None_'}",
        "",
        "## 3. Hardware Initialization Timeline Relative to `boot_mode_select`",
        "",
        "| Order | Relative Timing | Step Label | Target Address | Target Function | Call Site |",
        "|---|---|---|---|---|---|",
    ]
    for it in recon.init_timeline:
        lines.append(
            f"| {it.order} | **{it.relative_to_boot_mode_select}** | `{it.label}` | "
            f"`0x{it.target_addr:08x}` | `{it.target_name}` | `0x{it.call_site:08x}` |"
        )

    lines += [
        "",
        "## 4. Boot-Mode Decision Branches",
        "",
        "| Function | Instruction VA | Condition | Target | Outcome | Confidence |",
        "|---|---|---|---|---|---|",
    ]
    for br in recon.decision_branches:
        tgt_s = f"`{br.target_name}` (`0x{br.target_addr:08x}`)" if br.target_addr else f"`{br.target_name}`"
        lines.append(
            f"| `{br.function_name}` | `0x{br.instruction_addr:08x}` | `{br.condition}` | "
            f"{tgt_s} | {br.outcome} | **{br.confidence.value}** |"
        )

    lines += [
        "",
        "## 5. Reusable LK Functions for Custom Boot Menu",
        "",
        "| Capability | Reusable | Address | ISA | Function | Confidence | Usage Notes |",
        "|---|---|---|---|---|---|---|",
    ]
    for rf in recon.reusable_functions:
        isa_s = rf.isa.value if rf.isa else "-"
        fn_s = f"`{rf.function_name}`" if rf.function_name else "`UNKNOWN`"
        lines.append(
            f"| `{rf.capability}` | `{rf.reusable}` | {_hex(rf.address)} | {isa_s} | "
            f"{fn_s} | **{rf.confidence.value}** | {rf.usage_notes} |"
        )

    lines += [
        "",
        "## 6. Ranked Safe Integration Point Candidates (No Patch Applied)",
        "",
    ]
    for cand in recon.integration_candidates:
        fo = f"`0x{cand.file_offset:x}`" if cand.file_offset is not None else "`N/A`"
        lines += [
            f"### Candidate #{cand.rank}: `{cand.strategy}`",
            "",
            f"- **Function:** `{cand.function_name}` (`0x{cand.function_addr:08x}`)",
            f"- **Integration Address:** `0x{cand.integration_addr:08x}` (File Offset: {fo}, ISA: `{cand.isa.value}`, Confidence: **{cand.confidence.value}**)",
            f"- **Original Bytes / Instruction:** `{cand.original_bytes_hex}` -> `{cand.original_instruction}`",
            f"- **Pre-Initialized Hardware:** {', '.join(cand.pre_initialized_subsystems) or '_Unknown_'}",
            f"- **Post-Initialized Steps:** {', '.join(cand.post_initialized_subsystems) or '_None_'}",
            f"- **Preserved Mechanisms:** {'; '.join(cand.preserved_mechanisms)}",
            f"- **Rationale:** {cand.rationale}",
            f"- **Caveats:** {'; '.join(cand.caveats)}",
            "",
            "```asm",
        ]
        for row in cand.context_disassembly:
            mark = ">>>" if row["address"].lower() == f"0x{cand.integration_addr:08x}" else "   "
            ann = f"  ; {row['annotation']}" if row["annotation"] else ""
            lines.append(f"{mark} {row['address']}  {row['bytes']:<8}  {row['mnemonic']:<8} {row['operands']:<22}{ann}")
        lines += ["```", ""]

    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return str(out.resolve())


def export_ghidra_script(report: AnalysisReport, output_path: str) -> str:

    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)

    base_va = report.base_info.base_address or 0
    is_arm32 = report.arch.architecture.value == "ARM32"

    func_records = []
    for addr in sorted(report.functions.keys()):
        fn = report.functions[addr]
        if fn.name_confidence == ConfidenceLevel.UNKNOWN and not fn.subsystem_tags:
            continue
        func_records.append(
            {
                "addr": fn.address,
                "name": fn.name,
                "isa": fn.isa.value,
                "confidence": fn.name_confidence.value,
                "tags": fn.subsystem_tags,
                "evidence": fn.evidence[0].detail if fn.evidence else fn.discovery_source,
            }
        )

    sub_records = [
        {
            "role": f.role,
            "category": f.category.value,
            "addr": f.address,
            "name": f.function_name,
            "confidence": f.confidence.value,
            "summary": f.summary,
        }
        for f in report.subsystem_findings
        if f.address is not None
    ]

    script_lines = [
        "from ghidra.program.model.symbol import SourceType",
        "from java.math import BigInteger",
        "",
        f"TARGET_BINARY = {report.container.file_path!r}",
        f"TARGET_SHA256 = {report.container.sha256!r}",
        f"BASE_ADDRESS = 0x{base_va:08x}",
        f"PAYLOAD_OFFSET = 0x{report.container.payload_offset:x}",
        f"IS_ARM32 = {is_arm32!r}",
        f"FUNCTIONS = {pprint.pformat(func_records, width=100)}",
        f"SUBSYSTEMS = {pprint.pformat(sub_records, width=100)}",
        "",
        "def _set_thumb_mode(addr_obj, is_thumb):",
        "    if not IS_ARM32:",
        "        return",
        "    ctx = currentProgram.getProgramContext()",
        "    tmode = ctx.getRegister('TMode')",
        "    if tmode is not None:",
        "        ctx.setValue(tmode, addr_obj, addr_obj, BigInteger.valueOf(1 if is_thumb else 0))",
        "",
        "def run():",
        "    fm = currentProgram.getFunctionManager()",
        "    bm = currentProgram.getBookmarkManager()",
        "    listing = currentProgram.getListing()",
        "    applied = 0",
        "    for item in FUNCTIONS:",
        "        addr = toAddr(item['addr'])",
        "        is_thumb = (item['isa'] == 'Thumb')",
        "        _set_thumb_mode(addr, is_thumb)",
        "        disassemble(addr)",
        "        fn = fm.getFunctionAt(addr)",
        "        if fn is None:",
        "            fn = createFunction(addr, item['name'])",
        "        else:",
        "            if item['confidence'] == 'CONFIRMED' or fn.getName().startswith('FUN_'):",
        "                fn.setName(item['name'], SourceType.USER_DEFINED)",
        "        comment = '[LK Analyzer %s] %s | tags=%s | %s' % (",
        "            item['confidence'], item['name'], ','.join(item['tags']), item['evidence']",
        "        )",
        "        listing.setComment(addr, listing.PLATE_COMMENT, comment)",
        "        bm.setBookmark(addr, 'Analysis', 'LK_' + item['confidence'], item['name'])",
        "        applied += 1",
        "    for sub in SUBSYSTEMS:",
        "        addr = toAddr(sub['addr'])",
        "        bm.setBookmark(addr, 'Analysis', 'LK_SUBSYSTEM_' + sub['confidence'], sub['role'] + ': ' + sub['summary'])",
        "    print('LK Analyzer imported %d functions and %d subsystem bookmarks.' % (applied, len(SUBSYSTEMS)))",
        "",
        "run()",
        "",
    ]
    out.write_text("\n".join(script_lines), encoding="utf-8")
    return str(out.resolve())
