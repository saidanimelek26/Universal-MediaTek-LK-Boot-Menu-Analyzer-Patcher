# Universal MediaTek LK Boot Menu Analyzer & Patcher

One-command terminal tool that analyzes any MediaTek Little Kernel (`lk.bin`), reconstructs its boot flow, generates and validates a Linux-kernel-style `lk.config` (Kconfig format), and builds a safe patched binary with automatic backup and static disassembly verification.

## Quick Usage (One Command)

```powershell
# Full pipeline (Analyze -> Boot Flow -> <device>.config -> Patch -> Verify)
python main.py lk.bin

# Name the generated config after the device (saved as realme_c21.config)
python main.py lk.img --device "REALME C21"

# Pick a vivid color theme (neon, sunset, emerald, ocean)
python main.py lk.bin --theme sunset
python main.py lk.bin --theme emerald
python main.py lk.bin --theme ocean

# Minimal 2-byte auto-boot-menu patch (keeps original stock LK text UI)
python main.py lk.bin --mode minimal

# Use a manually edited kernel-style lk.config
python main.py lk.bin --config lk.config

# Dry-run preview (generates <device>.config & verifies without writing patched binary)
python main.py lk.bin --dry-run

# Extra terminal tools
python main.py --themes
python main.py lk.bin --disasm 0x81e13f60
python main.py lk.bin --search fastboot
```

## Kernel-Style Configuration (`<device>.config`)

Every run analyzes the binary and generates an editable device-named config file in standard `CONFIG_KEY=VALUE` format (no JSON, no HTML), for example `realme_c21.config`. Use `--device "REALME C21"` to set the device name explicitly; otherwise the tool derives it from embedded model properties or the LK build/project identifier. You can edit `CONFIG_PATCH_MODE`, `CONFIG_PATCH_UI_THEME`, or any verified address inside the config and re-run with `--config realme_c21.config`.
