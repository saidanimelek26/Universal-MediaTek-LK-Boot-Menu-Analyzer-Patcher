# Universal MediaTek LK Boot Menu Analyzer & Patcher

One-command terminal tool that analyzes any MediaTek Little Kernel (`lk.bin`), reconstructs its boot flow, generates and validates a Linux-kernel-style `lk.config` (Kconfig format), and builds a safe patched binary with automatic backup, cert2 secure-boot bypass, static disassembly verification, and the **Sunset Arcade** boot menu UI.

Developed by Melek Saidani. Released under the GNU General Public License v3.0 (GPL-3.0-only).

## Sunset Arcade Boot Menu UI

The vivid ARGB8888 boot menu uses the single built-in `sunset` theme (the old `neon`, `emerald` and `ocean` presets were removed):

- Layered plum/magenta gradient with stars, a striped sunset sun, and a four-color arcade top bar.
- Header credits `DEVELOPED BY MELEK SAIDANI`, title `B O O T  M E N U`, subtitle `CHOOSE YOUR BOOT PATH`, and a live countdown pill.
- Three rounded-style cards for `RECOVERY`, `FASTBOOT`, and `NORMAL BOOT`, each with its own gradient number block, label, description, chevrons, and a `SELECTED` tag on the active card.
- The old bottom footer text and the bottom `UP / DOWN / SELECT` hint box were removed.
- A 7-second automatic boot timer: if no key is pressed, `NORMAL BOOT` is selected automatically and Android starts. Pressing `VOL+`, `VOL-`, or `PWR` cancels the countdown and switches the pill to `MANUAL SELECT`.
- Controls: `VOL+` moves up, `VOL-` moves down, `PWR` confirms the highlighted mode.
- Works with any LK font scale (1-4) and with every detected `video_set_cursor` convention: pixel coordinates `(x, y)`, character cells `(column, row)`, and console cells `(row, column)` where the LK font is native 8x16.
- Automatically splits the UI executable code and its read-only tables/strings across two verified donor caves when no single donor region is large enough for the full vivid payload (used for MT6765/OPPO 6765 images such as the Realme C21), while single-cave images keep the contiguous layout.
- Initializes the LK keypad tables on menu entry and ignores keymap slots whose key code is zero, so boards where only one volume key is mapped still navigate all three options with that key while Power confirms.

## Quick Usage (One Command)

```powershell
# Full pipeline (Analyze -> Boot Flow -> <device>.config -> Patch -> Cert2 Bypass -> Verify)
python main.py lk.bin

# Name the generated config after the device (saved as realme_c21.config)
python main.py lk.img --device "REALME C21"

# Only one UI theme is available (kept for compatibility)
python main.py lk.bin --theme sunset

# Minimal 2-byte auto-boot-menu patch (keeps original stock LK text UI)
python main.py lk.bin --mode minimal

# Use a manually edited kernel-style lk.config
python main.py lk.bin --config lk.config

# Dry-run preview (generates <device>.config & verifies without writing patched binary)
python main.py lk.bin --dry-run

# Cert2 secure-boot bypass modes (default is auto -> override)
python main.py lk.bin --cert-bypass override
python main.py lk.bin --cert-bypass wrap
python main.py lk.bin --cert-bypass off

# Optional: explicitly suppress only the orange-state unlocked bootloader warning screen
# (off by default; the generated config records CONFIG_PATCH_DISABLE_ORANGE_WARNING=y only on invocation)
python main.py lk.bin --cert-bypass override --disable-orange-warning

# Extra terminal tools
python main.py --themes
python main.py lk.bin --disasm 0x81e13f60
python main.py lk.bin --search fastboot
```

## Kernel-Style Configuration (`<device>.config`)

Every run analyzes the binary and generates an editable device-named config file in standard `CONFIG_KEY=VALUE` format (no JSON, no HTML), for example `realme_c21.config`. Use `--device "REALME C21"` to set the device name explicitly; otherwise the tool derives it from embedded model properties or the LK build/project identifier. You can edit `CONFIG_PATCH_MODE`, `CONFIG_PATCH_UI_THEME`, `CONFIG_PATCH_CERT_BYPASS`, or any verified address inside the config and re-run with `--config realme_c21.config`.

## Cert2 Secure-Boot Bypass (Prevents Bricks from Stale Certificate Digests)

MediaTek LK images are MKIMG containers where every signed partition (`lk`, `lk_main_dtb`, ...) is followed by `cert1` and `cert2` certificate partitions. `cert2` is a DER ASN.1 certificate that embeds the SHA-256 digest of the partition header and the SHA-256 digest of the partition payload; the Preloader checks those digests before loading LK. Patching LK changes its payload digest, so on secure-boot enforced devices the stock `cert2` no longer matches and the device refuses to boot.

After patching the LK payload, the tool automatically rewrites the stale `cert2` certificate of the patched partition with a hash bypass, then re-parses the rebuilt image and verifies every partition payload and untouched certificate before writing the output. Two modes are supported:

- `override` (default for `auto`): prepends an ASN.1 context-specific `[0]` block that advertises the new header/image SHA-256 digests in front of the original `cert2` (2026 certificate-hash override weakness).
- `wrap`: prepends a DER `BIT STRING` wrapping the original `cert2` followed by a re-encoded certificate carrying the new digests (CVE-2023-20696).
- `off`: disables the bypass (legacy behavior; the output keeps stale `cert2` digests and may be rejected by the Preloader).

Some Preloader builds accept only one variant. For example, the MT6781 (`fleur`) Preloader build `20241209-233230` rejects `override` at cert-chain verification (`ret = 0x102006`) and accepts `wrap`; use `--cert-bypass wrap` for that device.

The mode is controlled by `--cert-bypass auto|override|wrap|off` or by `CONFIG_PATCH_CERT_BYPASS` in the generated Kconfig. With `auto` the tool applies `override` only when the image actually contains `cert2` certificate partitions; ELF/raw images and images without `cert2` are left untouched. If the image contains certificate partitions and the bypass fails (for example an unparseable `cert2`), the patch is aborted instead of silently producing an image that would fail verification.

If the original image ends with trailing zero padding (common for partition dumps padded to the partition size, such as a 4 MiB `lk_b.img`), the cert2 growth is absorbed by trimming an equal number of trailing zero bytes so the output keeps the exact original file size; otherwise the image grows by the size of the bypass block.

The cert2 implementation in `lk_analyzer/cert_bypass.py` is dependency-free (standard library only) and follows the on-disk semantics of [lk-unlock](https://github.com/georgiynesterov/lk-unlock), [liblk](https://github.com/R0rt1z2/liblk) and [lkpatcher](https://github.com/R0rt1z2/lkpatcher/).

> **Warning:** The bypass relies on Preloader verification weaknesses and only works on devices affected by them. Static validation cannot replace a real hardware test: keep a verified backup (the tool creates one automatically) and make sure you can restore the device before flashing a modified LK. Only modify devices you own.

## Optional Orange-State Warning Suppression

The unlocked-bootloader warning shown before Android (orange verified-boot state) is **not** disabled automatically. It is patched only when explicitly requested with `--disable-orange-warning`, or by setting `CONFIG_PATCH_DISABLE_ORANGE_WARNING=y` in the Kconfig and re-running with that config. When requested, the tool verifies the orange-state warning function from its identifying strings, records its address and byte hashes in the generated config, and replaces only its entry with a return-zero Thumb stub before the normal cert2 bypass step. The patch aborts if the warning function cannot be verified unambiguously or would overlap another patch region.

This hides only the orange-state warning screen. It does not change the `androidboot.verifiedbootstate=orange` value passed to Android, and it does not disable yellow, red, or dm-verity corruption warnings.

## License

Copyright (C) 2026 Melek Saidani.

This project is licensed under the GNU General Public License v3.0 only (`GPL-3.0-only`). See the [LICENSE](LICENSE) file for the full license text. You may redistribute and/or modify it under the terms of the GPL-3.0; any distributed derivative must remain free software under the same license and include the corresponding source code.

## Tests

```powershell
python -m unittest discover -s tests -v
```
