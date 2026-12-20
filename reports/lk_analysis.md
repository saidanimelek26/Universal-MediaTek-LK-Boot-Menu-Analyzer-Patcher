# MediaTek LK Phase One Binary Analysis Report

- **Tool Version:** `1.2.0` (Universal MediaTek LK Analyzer & Patcher (One-Command Terminal CLI))
- **Status:** `PHASE_ONE_AND_TWO_COMPLETED` — **Target binary modified:** `False` (strict read-only)
- **Timestamp (UTC):** `2026-12-20T21:50:52Z`

## 1. Binary & Container Identity

- **File:** `C:\Users\d\Documents\Projet par défaut\Universal-MediaTek-LK-Boot-Menu-Analyzer-Patcher\lk_b.img`
- **File Size:** `4,194,304` bytes (`0x400000`)
- **SHA-256:** `c62f6b776e9b006e4f999df87b1a3f5f233dd18fc2aa64ca06db21d972b2150a`
- **MD5:** `706810f1f3c65d84a7c2c09e160d6572`
- **Container Format:** `MTK_MKIMG_MULTI`
- **Active Payload Offset / Size:** `0x200` / `1,541,792` bytes (`0x1786a0`)
- **Detected SoC Hints:** `MT6781`, `MT6781V`, `MT6783V`, `MT8185V`, `MT6873`, `MT6570`, `MT6580`, `MT6582`, `MT6592`, `MT6735`, `MT6737`, `MT6739`, `MT6750`, `MT6753`, `MT6755`, `MT6757`, `MT6761`, `MT6763`, `MT6765`, `MT6768`, `MT6771`, `MT6779`, `MT6785`, `MT6795`, `MT6833`, `MT6853`, `MT6877`, `MT6885`, `MT6893`
- **Footers / Wrappers:** _None_

### MKIMG Container Parts

| # | Name | Header Offset | Payload Offset | Payload Size | Load Addr | Extended | Active |
|---|---|---|---|---|---|---|---|
| 0 | `lk` | `0x0` | `0x200` | `0x1786a0` | `UNKNOWN` | True | YES |
| 1 | `cert1` | `0x1788a0` | `0x178aa0` | `0x6ad` | `0x2234567812345678` | True |  |
| 2 | `cert2` | `0x179150` | `0x179350` | `0x3bd` | `0x2234567812345678` | True |  |
| 3 | `lk_main_dtb` | `0x179710` | `0x179910` | `0x21cf4` | `UNKNOWN` | True |  |
| 4 | `cert1` | `0x19b610` | `0x19b810` | `0x6ad` | `0x2234567812345678` | True |  |
| 5 | `cert2` | `0x19bec0` | `0x19c0c0` | `0x3bd` | `0x2234567812345678` | True |  |

## 2. Architecture & Addressing

- **CPU Architecture:** `ARM32` (**CONFIRMED**)
- **Instruction Set:** `ARM+Thumb` (ARM score `0.12`, Thumb score `0.59`, AArch64 score `0.04`)
- **Base Address:** `0x4c400000` (**CONFIRMED**)
- **Load Address:** `0x4c400000` (**INFERRED**)
- **Entry Point:** `0x4c400000` (**CONFIRMED**)
- **Linker Symbols (`crt0`/ELF):** `__code_start`=`0x4c400000`, `__data_start`=`0x4c528efc`, `__data_end`=`0x4c5786a0`, `__bss_start`=`0x4c5786a0`, `__bss_end`=`0x4c6b0b9c`, `kmain`=`0x4c42485c` (**CONFIRMED**)

### Memory & Binary Regions

| Region | Kind | Start VA | End VA | File Offset | Size | Confidence | Notes |
|---|---|---|---|---|---|---|---|
| `MKIMG_HEADER (lk)` | `HEADER` | `0x00000000` | `0x00000200` | `0x0` | `0x200` | **CONFIRMED** | MediaTek MKIMG header (v2/ext) |
| `.vectors` | `VECTOR_TABLE` | `0x4c400000` | `0x4c400020` | `0x200` | `0x20` | **CONFIRMED** | ARM32 8-entry exception vector table |
| `.text (estimated)` | `CODE_MIXED` | `0x4c400020` | `0x4c47ad20` | `0x220` | `0x7ad00` | **INFERRED** | Primary executable code region (ARM+Thumb) |
| `.rodata (estimated)` | `RODATA` | `0x4c47ad20` | `0x4c528efc` | `0x7af20` | `0xae1dc` | **INFERRED** | Read-only strings, format templates, and constant tables |
| `.data` | `DATA` | `0x4c528efc` | `0x4c5786a0` | `0x1290fc` | `0x4f7a4` | **CONFIRMED** | Initialized writable data / function pointer tables (from crt0 linker symbols) |
| `.bss` | `BSS` | `0x4c5786a0` | `0x4c6b0b9c` | N/A (RAM) | `0x1384fc` | **CONFIRMED** | Zero-initialized runtime RAM region (not stored in binary image) |

## 3. Discovered LK `APP_START` Descriptors

| App Name | Table VA | `init` Function | `entry` Function | Flags | Confidence |
|---|---|---|---|---|---|
| `mt_boot` | `0x4c528eec` | `0x4c4295c8` (Thumb) | `NULL` | `0x0` | **CONFIRMED** |

## 4. Reconstructed Boot Execution Flow

| Boot Stage | Role | Address | Function Name | Confidence | Immediate Callees (Sample) |
|---|---|---|---|---|---|
| Stage 1: Reset / crt0 | `boot_entry` | `0x4c400000` | `_start` | **CONFIRMED** | _reset_handler (0x4c400024) |
| Stage 2: LK Kernel Main | `kmain` | `0x4c42485c` | `kmain` | **CONFIRMED** | sub_4c4254e8 (0x4c4254e8), sub_4c422c68 (0x4c422c68), bootarg_addr (0x4c402704), sub_4c45ee4c (0x4c45ee4c) |
| Stage 3: Bootstrap Thread | `bootstrap2` | `0x4c4247ec` | `bootstrap2` | **CONFIRMED** | sub_4c43e998 (0x4c43e998), sub_4c422ca8 (0x4c422ca8), sub_4c426514 (0x4c426514), platform_init (0x4c4029a8) |
| Stage 4: Platform Hardware Init | `platform_init` | `0x4c4029a8` | `platform_init` | **CONFIRMED** | sub_4c45ee4c (0x4c45ee4c), sub_4c43e998 (0x4c43e998), sub_4c402680 (0x4c402680), sub_4c472f74 (0x4c472f74) |
| Stage 5: LK Apps Launcher | `apps_init` | `0x4c425ea8` | `inferred_apps_init` | **INFERRED** | sub_4c425e9c (0x4c425e9c), sub_4c43f0e4 (0x4c43f0e4), thread_create (0x4c424fe0), sub_4c4251f4 (0x4c4251f4) |
| Stage 6: Main Boot App (mt_boot/aboot) | `boot_app_init` | `0x4c4295c8` | `app_mt_boot_init` | **CONFIRMED** | sub_4c45a750 (0x4c45a750), sub_4c423880 (0x4c423880), sub_4c43fb84 (0x4c43fb84), sub_4c43fbd8 (0x4c43fbd8) |
| Stage 7: Boot-Mode Decision | `boot_mode_select` | `0x4c403554` | `inferred_boot_mode_select` | **INFERRED** | vmalloc_start (0x4c435ec8), sub_4c438a94 (0x4c438a94), sub_4c423f64 (0x4c423f64), sub_4c4309e4 (0x4c4309e4) |
| Stage 7b: Built-in Boot Menu (if present) | `boot_mode_menu_select` | `UNKNOWN` | `<UNKNOWN>` | **UNKNOWN** | - |
| Stage 8a: Normal Android Boot Load | `boot_linux_from_storage` | `0x4c42c968` | `cmd_boot` | **INFERRED** | sub_4c43f6a0 (0x4c43f6a0), sub_4c43f854 (0x4c43f854), sub_4c451794 (0x4c451794), sub_4c43e998 (0x4c43e998) |
| Stage 8b: Recovery Boot Load | `recovery_load` | `UNKNOWN` | `<UNKNOWN>` | **UNKNOWN** | - |
| Stage 8c: Fastboot Mode Entry | `fastboot_init` | `0x4c42aae4` | `fastboot_init` | **CONFIRMED** | sub_4c43e998 (0x4c43e998), sub_4c403438 (0x4c403438), sub_4c43f654 (0x4c43f654), adc_driver (0x4c425f80) |
| Stage 9: Kernel Handoff | `boot_linux` | `0x4c426da4` | `inferred_boot_linux` | **INFERRED** | sub_4c43eaec (0x4c43eaec), sub_4c4515dc (0x4c4515dc), sub_4c451ea0 (0x4c451ea0), sub_4c423880 (0x4c423880) |

## 5. LK Subsystem Findings (Confirmed vs Inferred vs Unknown)

| Category | Role | Address | ISA | Function | Confidence | Top Evidence |
|---|---|---|---|---|---|---|
| `boot_init` | `boot_entry` | `0x4c400000` | ARM | `_start` | **CONFIRMED** | Image entry point at 0x4c400000 |
| `boot_init` | `kmain` | `0x4c42485c` | Thumb | `kmain` | **CONFIRMED** | Direct crt0.S boot call target before halt loop |
| `boot_init` | `bootstrap2` | `0x4c4247ec` | Thumb | `bootstrap2` | **CONFIRMED** | Discovered via func_ptr (Thumb) |
| `boot_init` | `boot_app_init` | `0x4c4295c8` | Thumb | `app_mt_boot_init` | **CONFIRMED** | APP_START(mt_boot) init=0x4c4295c8, entry=0x00000000 |
| `boot_init` | `apps_init` | `0x4c425ea8` | Thumb | `inferred_apps_init` | **INFERRED** | Strong string match: 'starting app %s' |
| `boot_init` | `platform_init` | `0x4c4029a8` | Thumb | `platform_init` | **CONFIRMED** | Function name `platform_init` (CONFIRMED) matches role `platform_init` |
| `boot_init` | `platform_early_init` | `0x4c402704` | Thumb | `bootarg_addr` | **INFERRED** | Strong string match: 'platform_early_init' |
| `boot_mode` | `boot_mode_select` | `0x4c403554` | Thumb | `inferred_boot_mode_select` | **INFERRED** | Strong string match: '[FASTBOOT] reboot to boot loader' |
| `boot_mode` | `boot_mode_menu_select` | `UNKNOWN` | - | `UNKNOWN` | **UNKNOWN** | Not located: Built-in interactive LK boot menu (Volume Up/Down selection for Recovery/Fastboot/Norma |
| `kernel_load` | `boot_linux_from_storage` | `0x4c42c968` | Thumb | `cmd_boot` | **INFERRED** | Strong string match: '[%s] Android Boot IMG Hdr - Magic 	        : %s' |
| `kernel_load` | `boot_linux` | `0x4c426da4` | Thumb | `inferred_boot_linux` | **INFERRED** | Strong string match: 'booting linux @ %p, ramdisk @ %p (%d)' |
| `recovery_load` | `recovery_load` | `UNKNOWN` | - | `UNKNOWN` | **UNKNOWN** | Not located: Loads Android recovery image header and payload (no matching symbols or string XREFs ve |
| `fastboot` | `fastboot_init` | `0x4c42aae4` | Thumb | `fastboot_init` | **CONFIRMED** | Function name `fastboot_init` (CONFIRMED) matches role `fastboot_init` |
| `display` | `mt_disp_init` | `0x4c4008cc` | Thumb | `fb_va` | **INFERRED** | Strong string match: '[DISP]mt_disp_init() done' |
| `display` | `mt_disp_power_update` | `0x4c400d50` | Thumb | `mt_disp_update` | **CONFIRMED** | Function name `mt_disp_update` (CONFIRMED) matches role `mt_disp_power_update` |
| `input` | `kpd_init` | `UNKNOWN` | - | `UNKNOWN` | **UNKNOWN** | Not located: Keypad controller and PMIC keypad clock initialization (no matching symbols or string X |
| `input` | `key_detect` | `0x4c4044b4` | Thumb | `inferred_key_detect` | **INFERRED** | Strong string match: 'power key is pressed' |
| `usb` | `usb_udc_init` | `0x4c458398` | Thumb | `inferred_usb_udc_init` | **INFERRED** | Strong string match: 'udc cannot start before init' |
| `charging_hw` | `pmic_init` | `0x4c41cc44` | Thumb | `pmic_init` | **CONFIRMED** | Function name `pmic_init` (CONFIRMED) matches role `pmic_init` |
| `charging_hw` | `pmic_io_interface` | `0x4c41c4b4` | Thumb | `pmic_read_interface` | **CONFIRMED** | Function name `pmic_read_interface` (CONFIRMED) matches role `pmic_io_interface` |
| `charging_hw` | `battery_init` | `0x4c45d668` | Thumb | `inferred_battery_init` | **INFERRED** | Strong string match: '[mt65xx_bat_init] KPOC+PWRKEY => change boot mode' |
| `charging_hw` | `charger_detect` | `UNKNOWN` | - | `UNKNOWN` | **UNKNOWN** | Not located: USB/AC charger type detection (Standard Charger / Charging Host / USB Host) (no matchin |
| `charging_hw` | `charger_hw_control` | `UNKNOWN` | - | `UNKNOWN` | **UNKNOWN** | Not located: Hardware charging voltage/current/PMIC register control (actual battery charging enable |
| `charging_ui` | `charging_display_ui` | `0x4c404728` | Thumb | `inferred_charging_display_ui` | **INFERRED** | Strong string match: 'mt_disp_show_boot_logo' |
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

- `app/mt_boot/aee/mrdump_datafs.c`
- `app/mt_boot/aee/mrdump_elf.c`
- `app/mt_boot/aee/mrdump_mpart.c`
- `app/mt_boot/aee/mrdump_rsvmem.c`
- `app/mt_boot/aee/mrdump_setup.c`
- `app/mt_boot/aee/mrdump_zip.c`
- `app/mt_boot/bootargs.c`
- `app/mt_boot/crypto/mpi.c`
- `app/mt_boot/fastboot.c`
- `app/mt_boot/fdt_op.c`
- `app/mt_boot/miunlock.c`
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
- `platform/mt6781/../common/emi/emi_info_v2.c`
- `platform/mt6781/aee_platform_debug.c`
- `platform/mt6781/ccci_lk_load_img_plat.c`
- `platform/mt6781/ddp_dsi.c`
- `platform/mt6781/ddp_manager.c`
- `platform/mt6781/ddp_ovl.c`
- `platform/mt6781/ddp_path.c`
- `platform/mt6781/ddp_pwm.c`
- `platform/mt6781/ddp_rdma.c`
- `platform/mt6781/disp_lcm.c`
- `platform/mt6781/mt_adsp.c`
- `platform/mt6781/mt_disp_drv.c`
- `platform/mt6781/mt_scp.c`
- `platform/mt6781/mt_scp_excep.c`
- `platform/mt6781/platform.c`

---
_Read-only static analysis. No LK binary modifications or patches have been applied._
