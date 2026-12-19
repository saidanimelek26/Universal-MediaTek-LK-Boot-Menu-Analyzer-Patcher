# MediaTek LK Phase One Binary Analysis Report

- **Tool Version:** `1.1.0` (Universal MediaTek LK Analyzer & Patcher (One-Command Terminal CLI))
- **Status:** `PHASE_ONE_AND_TWO_COMPLETED` — **Target binary modified:** `False` (strict read-only)
- **Timestamp (UTC):** `2026-12-19T21:42:49Z`

## 1. Binary & Container Identity

- **File:** `C:\Users\d\Downloads\LineageOS-20-gki\lk.img`
- **File Size:** `3,474,352` bytes (`0x3503b0`)
- **SHA-256:** `548d867eadc4a46c724e62838406a6488d74f5278b071704eaabdf7e108a043e`
- **MD5:** `44149cd0239ef672826f81657dfaea5c`
- **Container Format:** `MTK_MKIMG_MULTI`
- **Active Payload Offset / Size:** `0x200` / `3,325,348` bytes (`0x32bda4`)
- **Detected SoC Hints:** `MT6570`, `MT6580`, `MT6582`, `MT6592`, `MT6735`, `MT6737`, `MT6739`, `MT6750`, `MT6753`, `MT6755`, `MT6757`, `MT6761`, `MT6762`, `MT6762G`, `MT6762M`, `MT6762R`, `MT6762V`, `MT6763`, `MT6765`, `MT6765G`, `MT6765T`, `MT6765V`, `MT6768`, `MT6771`, `MT6779`, `MT6785`, `MT6795`, `MT6833`, `MT6853`, `MT6873`, `MT6885`, `MT6893`
- **Footers / Wrappers:** _None_

### MKIMG Container Parts

| # | Name | Header Offset | Payload Offset | Payload Size | Load Addr | Extended | Active |
|---|---|---|---|---|---|---|---|
| 0 | `lk` | `0x0` | `0x200` | `0x32bda4` | `UNKNOWN` | True | YES |
| 1 | `cert1` | `0x32bfb0` | `0x32c1b0` | `0x6ad` | `0x2234567812345678` | True |  |
| 2 | `cert2` | `0x32c860` | `0x32ca60` | `0x3bd` | `0x2234567812345678` | True |  |
| 3 | `lk_main_dtb` | `0x32ce20` | `0x32d020` | `0x22513` | `UNKNOWN` | True |  |
| 4 | `cert1` | `0x34f540` | `0x34f740` | `0x6ad` | `0x2234567812345678` | True |  |
| 5 | `cert2` | `0x34fdf0` | `0x34fff0` | `0x3bd` | `0x2234567812345678` | True |  |

## 2. Architecture & Addressing

- **CPU Architecture:** `ARM32` (**CONFIRMED**)
- **Instruction Set:** `ARM` (ARM score `0.16`, Thumb score `0.61`, AArch64 score `0.14`)
- **Base Address:** `0x48000000` (**CONFIRMED**)
- **Load Address:** `0x48000000` (**INFERRED**)
- **Entry Point:** `0x48000000` (**CONFIRMED**)
- **Linker Symbols (`crt0`/ELF):** `__code_start`=`0x48000000`, `__data_start`=`0x480abd80`, `__data_end`=`0x4832bda4`, `__bss_start`=`0x4832bda4`, `__bss_end`=`0x483d7694`, `kmain`=`0x480205a4` (**CONFIRMED**)

### Memory & Binary Regions

| Region | Kind | Start VA | End VA | File Offset | Size | Confidence | Notes |
|---|---|---|---|---|---|---|---|
| `MKIMG_HEADER (lk)` | `HEADER` | `0x00000000` | `0x00000200` | `0x0` | `0x200` | **CONFIRMED** | MediaTek MKIMG header (v2/ext) |
| `.vectors` | `VECTOR_TABLE` | `0x48000000` | `0x48000020` | `0x200` | `0x20` | **CONFIRMED** | ARM32 8-entry exception vector table |
| `.text (estimated)` | `CODE_ARM` | `0x48000020` | `0x48071c20` | `0x220` | `0x71c00` | **INFERRED** | Primary executable code region (ARM) |
| `.rodata (estimated)` | `RODATA` | `0x48071c20` | `0x480abd80` | `0x71e20` | `0x3a160` | **INFERRED** | Read-only strings, format templates, and constant tables |
| `.data` | `DATA` | `0x480abd80` | `0x4832bda4` | `0xabf80` | `0x280024` | **CONFIRMED** | Initialized writable data / function pointer tables (from crt0 linker symbols) |
| `.bss` | `BSS` | `0x4832bda4` | `0x483d7694` | N/A (RAM) | `0xab8f0` | **CONFIRMED** | Zero-initialized runtime RAM region (not stored in binary image) |

## 3. Discovered LK `APP_START` Descriptors

| App Name | Table VA | `init` Function | `entry` Function | Flags | Confidence |
|---|---|---|---|---|---|
| `mt_boot` | `0x480abd70` | `0x48024b4c` (Thumb) | `NULL` | `0x0` | **CONFIRMED** |

## 4. Reconstructed Boot Execution Flow

| Boot Stage | Role | Address | Function Name | Confidence | Immediate Callees (Sample) |
|---|---|---|---|---|---|
| Stage 1: Reset / crt0 | `boot_entry` | `0x48000000` | `_start` | **CONFIRMED** | _reset_handler (0x48000024) |
| Stage 2: LK Kernel Main | `kmain` | `0x480205a4` | `kmain` | **CONFIRMED** | sub_48004afc (0x48004afc), sub_48021230 (0x48021230), sub_4801e804 (0x4801e804), bootarg_addr (0x48002aa8) |
| Stage 3: Bootstrap Thread | `bootstrap2` | `0x48020534` | `bootstrap2` | **CONFIRMED** | sub_480366f8 (0x480366f8), sub_4801e840 (0x4801e840), sub_48021c74 (0x48021c74), platform_init (0x48002ccc) |
| Stage 4: Platform Hardware Init | `platform_init` | `0x48002ccc` | `platform_init` | **CONFIRMED** | sub_48004afc (0x48004afc), sub_480366f8 (0x480366f8), sub_48002a5c (0x48002a5c), sub_480502f8 (0x480502f8) |
| Stage 5: LK Apps Launcher | `apps_init` | `0x48021bf0` | `inferred_apps_init` | **INFERRED** | sub_48021be4 (0x48021be4), sub_48036db4 (0x48036db4), thread_create (0x48020d28), sub_48020f3c (0x48020f3c) |
| Stage 6: Main Boot App (mt_boot/aboot) | `boot_app_init` | `0x48024b4c` | `app_mt_boot_init` | **CONFIRMED** | sub_48067b38 (0x48067b38), sub_48067270 (0x48067270), sub_4804f084 (0x4804f084), sub_4801f418 (0x4801f418) |
| Stage 7: Boot-Mode Decision | `boot_mode_select` | `0x48003838` | `inferred_boot_mode_select` | **INFERRED** | vmalloc_start (0x48029908), sub_4801fb5c (0x4801fb5c), sub_48026f78 (0x48026f78), sub_48007be4 (0x48007be4) |
| Stage 7b: Built-in Boot Menu (if present) | `boot_mode_menu_select` | `UNKNOWN` | `<UNKNOWN>` | **UNKNOWN** | - |
| Stage 8a: Normal Android Boot Load | `boot_linux_from_storage` | `0x48024470` | `inferred_boot_linux_from_storage` | **INFERRED** | sub_48047138 (0x48047138), sub_480479e8 (0x480479e8), sub_48047834 (0x48047834), sub_4802735c (0x4802735c) |
| Stage 8b: Recovery Boot Load | `recovery_load` | `UNKNOWN` | `<UNKNOWN>` | **UNKNOWN** | - |
| Stage 8c: Fastboot Mode Entry | `fastboot_init` | `0x48025a08` | `fastboot_init` | **CONFIRMED** | sub_480366f8 (0x480366f8), sub_48036478 (0x48036478), sub_4803646c (0x4803646c), sub_48036430 (0x48036430) |
| Stage 9: Kernel Handoff | `boot_linux` | `0x48022674` | `inferred_boot_linux` | **INFERRED** | sub_48037630 (0x48037630), sub_4802dd98 (0x4802dd98), sub_4801f418 (0x4801f418), sub_48037524 (0x48037524) |

## 5. LK Subsystem Findings (Confirmed vs Inferred vs Unknown)

| Category | Role | Address | ISA | Function | Confidence | Top Evidence |
|---|---|---|---|---|---|---|
| `boot_init` | `boot_entry` | `0x48000000` | ARM | `_start` | **CONFIRMED** | Image entry point at 0x48000000 |
| `boot_init` | `kmain` | `0x480205a4` | Thumb | `kmain` | **CONFIRMED** | Direct crt0.S boot call target before halt loop |
| `boot_init` | `bootstrap2` | `0x48020534` | Thumb | `bootstrap2` | **CONFIRMED** | Discovered via func_ptr (Thumb) |
| `boot_init` | `boot_app_init` | `0x48024b4c` | Thumb | `app_mt_boot_init` | **CONFIRMED** | APP_START(mt_boot) init=0x48024b4c, entry=0x00000000 |
| `boot_init` | `apps_init` | `0x48021bf0` | Thumb | `inferred_apps_init` | **INFERRED** | Strong string match: 'starting app %s' |
| `boot_init` | `platform_init` | `0x48002ccc` | Thumb | `platform_init` | **CONFIRMED** | Function name `platform_init` (CONFIRMED) matches role `platform_init` |
| `boot_init` | `platform_early_init` | `0x48002aa8` | Thumb | `bootarg_addr` | **INFERRED** | Strong string match: 'platform_early_init' |
| `boot_mode` | `boot_mode_select` | `0x48003838` | Thumb | `inferred_boot_mode_select` | **INFERRED** | Strong string match: 'reboot_meta_flag' |
| `boot_mode` | `boot_mode_menu_select` | `UNKNOWN` | - | `UNKNOWN` | **UNKNOWN** | Not located: Built-in interactive LK boot menu (Volume Up/Down selection for Recovery/Fastboot/Norma |
| `kernel_load` | `boot_linux_from_storage` | `0x48024470` | Thumb | `inferred_boot_linux_from_storage` | **INFERRED** | Strong string match: 'oppo_boot_mode=%d' |
| `kernel_load` | `boot_linux` | `0x48022674` | Thumb | `inferred_boot_linux` | **INFERRED** | Strong string match: 'booting linux @ %p, ramdisk @ %p (%d)' |
| `recovery_load` | `recovery_load` | `UNKNOWN` | - | `UNKNOWN` | **UNKNOWN** | Not located: Loads Android recovery image header and payload (no matching symbols or string XREFs ve |
| `fastboot` | `fastboot_init` | `0x48025a08` | Thumb | `fastboot_init` | **CONFIRMED** | Function name `fastboot_init` (CONFIRMED) matches role `fastboot_init` |
| `display` | `mt_disp_init` | `0x48000d14` | Thumb | `fb_va` | **INFERRED** | Strong string match: '[DISP]mt_disp_init() done' |
| `display` | `mt_disp_power_update` | `0x48001004` | Thumb | `inferred_mt_disp_power_update` | **INFERRED** | Strong string match: 'mt_disp_power %d' |
| `input` | `kpd_init` | `UNKNOWN` | - | `UNKNOWN` | **UNKNOWN** | Not located: Keypad controller and PMIC keypad clock initialization (no matching symbols or string X |
| `input` | `key_detect` | `0x48004d98` | Thumb | `inferred_key_detect` | **INFERRED** | Strong string match: 'mtk detect key function pmic_detect_homekey pressed' |
| `usb` | `usb_udc_init` | `0x4804d128` | Thumb | `inferred_usb_udc_init` | **INFERRED** | Strong string match: 'udc cannot start before init' |
| `charging_hw` | `pmic_init` | `0x480070dc` | Thumb | `pmic_init` | **CONFIRMED** | Function name `pmic_init` (CONFIRMED) matches role `pmic_init` |
| `charging_hw` | `pmic_io_interface` | `0x48006e2c` | Thumb | `pmic_read_interface` | **CONFIRMED** | Function name `pmic_read_interface` (CONFIRMED) matches role `pmic_io_interface` |
| `charging_hw` | `battery_init` | `0x480516d0` | Thumb | `inferred_battery_init` | **INFERRED** | Strong string match: '[BATTERY] battery voltage(%dmV) <= CLV ! Can not Boot Linux Kernel !! ' |
| `charging_hw` | `charger_detect` | `UNKNOWN` | - | `UNKNOWN` | **UNKNOWN** | Not located: USB/AC charger type detection (Standard Charger / Charging Host / USB Host) (no matchin |
| `charging_hw` | `charger_hw_control` | `UNKNOWN` | - | `UNKNOWN` | **UNKNOWN** | Not located: Hardware charging voltage/current/PMIC register control (actual battery charging enable |
| `charging_ui` | `charging_display_ui` | `0x4800500c` | Thumb | `oppo_test` | **INFERRED** | Strong string match: 'mt_disp_show_boot_logo' |
| `display` | `video_printf` | `UNKNOWN` | - | `UNKNOWN` | **UNKNOWN** | Framebuffer text printing routine (video_printf) was not confirmed. |

## 6. Display & Input Readiness Summary

- **Display Init Found:** `True` (`INFERRED`)
- **Display Power / Framebuffer Helpers Found:** `True`
- **Framebuffer Text Renderer (`video_printf`) Found:** `False`
- **Built-in MTK Boot Menu Present:** `False`
- **Keypad Init / Key Detect Found:** `False` / `True`
- **Notes:** No built-in boot menu detected; display and key primitives must be individually verified.

## 7. Charging & PMIC Hardware vs UI Assessment

### Hardware Charging Infrastructure (`CHARGING_HW`)
- **PMIC Init / Interface Found:** `True` (`CONFIRMED`)
- **Battery Init / Voltage Sensing Found:** `True` (`INFERRED`)
- **Charger Type Detection Found:** `False`
- **Charger HW Register Control Found:** `False`
- **KPOC / CLV Power-Off Charging Strings Detected:** `True`

### Visual Charging UI Only (`CHARGING_UI`)
- **Charging / Logo Display Routine Found:** `True` (`INFERRED`)
- **Warning:** Visual charging/battery logo rendering is strictly UI-only and does NOT guarantee PMIC charging current enablement or watchdog/thermal safety.

## 8. Embedded Source File Paths Detected

- `app/mt_boot/aee/mrdump_dummy.c`
- `app/mt_boot/bootargs.c`
- `app/mt_boot/fastboot.c`
- `app/mt_boot/fdt_op.c`
- `app/mt_boot/mt_boot.c`
- `app/mt_boot/odm_mdtbo.c`
- `app/mt_boot/sec/img_utils.c`
- `app/mt_boot/sec/sec_boot.c`
- `dev/md_com/lk_load_md_wrapper.c`
- `kernel/dpc.c`
- `kernel/event.c`
- `kernel/main.c`
- `kernel/mutex.c`
- `kernel/thread.c`
- `lib/mblock/mblock_v2.c`
- `platform/common/avb/libavb/avb_chain_partition_descriptor.c`
- `platform/common/avb/libavb/avb_cmdline.c`
- `platform/common/avb/libavb/avb_descriptor.c`
- `platform/common/avb/libavb/avb_footer.c`
- `platform/common/avb/libavb/avb_hash_descriptor.c`
- `platform/common/avb/libavb/avb_hashtree_descriptor.c`
- `platform/common/avb/libavb/avb_kernel_cmdline_descriptor.c`
- `platform/common/avb/libavb/avb_property_descriptor.c`
- `platform/common/avb/libavb/avb_rsa.c`
- `platform/common/avb/libavb/avb_sysdeps_posix.c`
- `platform/common/avb/libavb/avb_util.c`
- `platform/common/avb/libavb/avb_vbmeta_image.c`
- `platform/common/avb/libavb_user/avb_user_verification.c`
- `platform/common/boot/avb20/avb_cmdline.c`
- `platform/common/boot/boot_info.c`
- `platform/common/md/ccci_ld_md_sec.c`
- `platform/common/spm/spm_common.c`
- `platform/mt6765/aee_platform_debug.c`
- `platform/mt6765/ccci_lk_load_img_plat.c`
- `platform/mt6765/ddp_dsi.c`
- `platform/mt6765/ddp_manager.c`
- `platform/mt6765/ddp_ovl.c`
- `platform/mt6765/ddp_path.c`
- `platform/mt6765/ddp_pwm.c`
- `platform/mt6765/ddp_rdma.c`
- `platform/mt6765/disp_lcm.c`
- `platform/mt6765/mt_disp_drv.c`
- `platform/mt6765/mt_scp_excep.c`
- `platform/mt6765/platform.c`

---
_Read-only static analysis. No LK binary modifications or patches have been applied._
