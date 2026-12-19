# MediaTek LK Phase Two: Boot Flow Reconstruction & Integration Analysis

- **Target Binary:** `C:\Users\d\Downloads\LineageOS-20-gki\lk.img`
- **SHA-256:** `548d867eadc4a46c724e62838406a6488d74f5278b071704eaabdf7e108a043e` (read-only, untouched)
- **Architecture / ISA:** `ARM32` / `ARM`
- **Base Address:** `0x48000000` (**CONFIRMED**)
- **Summary:** Recommended Phase 2 integration strategy: MODERN_TEXT_BOOT_MENU at 0x48024c4a (file offset 0x24e4a) inside app_mt_boot_init [Thumb, CONFIRMED]. g_boot_mode=0x4832e5dc [CONFIRMED] (FASTBOOT=99, RECOVERY=2).

## 1. Visual Execution Flow

```mermaid
flowchart TD
    S1["1. _start @ 0x48000000 [CONFIRMED]"]
    S2["2. kmain @ 0x480205a4 [CONFIRMED]"]
    S3["3. bootstrap2 @ 0x48020534 [CONFIRMED]"]
    S4["4. platform_init @ 0x48002ccc [CONFIRMED]"]
    S4A["4a. inferred_boot_mode_select @ 0x48003838 [INFERRED]"]
    S4B["4b. boot_menu_gate [UNKNOWN]"]
    S4M["Built-in Menu: boot_mode_menu_select [UNKNOWN]"]
    S5["5. inferred_apps_init @ 0x48021bf0 [INFERRED]"]
    S6["6. app_mt_boot_init @ 0x48024b4c [CONFIRMED]"]
    FB["Fastboot: fastboot_init @ 0x48025a08 [CONFIRMED]"]
    BLFS["Storage Load: inferred_boot_linux_from_storage @ 0x48024470 [INFERRED]"]
    REC["Recovery Load: recovery_load [UNKNOWN]"]
    KERN["Kernel Handoff: inferred_boot_linux @ 0x48022674 [INFERRED]"]
    S1 --> S2 --> S3 --> S4
    S4 --> S4A --> S4B --> S4M
    S4 --> S5 --> S6
    S6 -->|"g_boot_mode == 99"| FB
    S6 -->|"g_boot_mode != 99"| BLFS
    BLFS -->|"g_boot_mode == 2"| REC --> KERN
    BLFS -->|"NORMAL_BOOT"| KERN
```

```text
========================================================================
 PHASE TWO: RECONSTRUCTED MEDIATEK LK BOOT EXECUTION FLOW
========================================================================
  [1] _start @ 0x48000000 [CONFIRMED]
        |
  [2] kmain @ 0x480205a4 [CONFIRMED]  (platform_early_init -> PMIC / UART / WDT)
        |
  [3] bootstrap2 @ 0x48020534 [CONFIRMED]
        |
  [4] platform_init @ 0x48002ccc [CONFIRMED]
        |   (Storage -> ENV -> Display/Logo -> Keypad/Backlight)
        +--> [4a] inferred_boot_mode_select @ 0x48003838 [INFERRED]
        |          +--> [4b] boot_menu_gate [UNKNOWN]
        |          |          +--> boot_mode_menu_select [UNKNOWN]
        |          |               sets g_boot_mode (0x4832e5dc): Recovery=2 / Fastboot=99 / Normal=0
        |   (Post boot_mode_select: battery_init / CLV / show_logo)
        |
  [5] inferred_apps_init @ 0x48021bf0 [INFERRED]
        |
  [6] app_mt_boot_init @ 0x48024b4c [CONFIRMED]
        +--> if g_boot_mode == 99 (FASTBOOT):
        |       fastboot_init @ 0x48025a08 [CONFIRMED] -> udc_start
        |
        +--> else:
                inferred_boot_linux_from_storage @ 0x48024470 [INFERRED]
                  +--> if g_boot_mode == 2 (RECOVERY): recovery_load [UNKNOWN]
                  +--> else (NORMAL SYSTEM):               mboot_android_load_bootimg_hdr
                  |
                inferred_boot_linux @ 0x48022674 [INFERRED] (Final Linux Kernel Handoff)
========================================================================
```

## 2. Boot Mode State Variable (`g_boot_mode`)

- **GOT / Reference Address:** `0x4832bb68`
- **Resolved Variable Address:** `0x4832e5dc` (**CONFIRMED**)
- **Mode Values:** `NORMAL=0`, `RECOVERY=2`, `FASTBOOT=99`, `DOWNLOAD=None`
- **Writer Functions:** `0x48003838`
- **Reader Functions:** `0x48024470`, `0x48024b4c`

## 3. Hardware Initialization Timeline Relative to `boot_mode_select`

| Order | Relative Timing | Step Label | Target Address | Target Function | Call Site |
|---|---|---|---|---|---|
| 1 | **BEFORE** | `pmic_init` | `0x480070dc` | `pmic_init` | `0x48002b6a` |
| 2 | **BEFORE** | `fb_va` | `0x48000d14` | `fb_va` | `0x48002e66` |
| 3 | **AT** | `boot_mode_select` | `0x48003838` | `inferred_boot_mode_select` | `0x48002e9e` |
| 4 | **AFTER** | `check_sw_ocv` | `0x48050848` | `check_sw_ocv` | `0x48002f94` |

## 4. Boot-Mode Decision Branches

| Function | Instruction VA | Condition | Target | Outcome | Confidence |
|---|---|---|---|---|---|
| `inferred_boot_mode_select` | `0x48003846` | `bl #0x48029908` | `vmalloc_start` (`0x48029908`) | Special boot-mode check | **INFERRED** |
| `inferred_boot_mode_select` | `0x4800384e` | `bl #0x4801fb5c` | `sub_4801fb5c` (`0x4801fb5c`) | Special boot-mode check | **INFERRED** |
| `inferred_boot_mode_select` | `0x48003856` | `bl #0x48026f78` | `sub_48026f78` (`0x48026f78`) | Special boot-mode check | **INFERRED** |
| `inferred_boot_mode_select` | `0x48003860` | `bl #0x48007be4` | `sub_48007be4` (`0x48007be4`) | Special boot-mode check | **INFERRED** |
| `inferred_boot_mode_select` | `0x4800386a` | `bl #0x48007c94` | `sub_48007c94` (`0x48007c94`) | Special boot-mode check | **INFERRED** |
| `inferred_boot_mode_select` | `0x48003872` | `bl #0x48007cb8` | `sub_48007cb8` (`0x48007cb8`) | Special boot-mode check | **INFERRED** |
| `inferred_boot_mode_select` | `0x4800387c` | `bl #0x48007cd8` | `sub_48007cd8` (`0x48007cd8`) | Special boot-mode check | **INFERRED** |
| `inferred_boot_mode_select` | `0x4800388c` | `bl #0x4804f084` | `sub_4804f084` (`0x4804f084`) | Special boot-mode check | **INFERRED** |
| `inferred_boot_mode_select` | `0x480038b0` | `bl #0x48056924` | `sub_48056924` (`0x48056924`) | Special boot-mode check | **INFERRED** |
| `inferred_boot_mode_select` | `0x480038be` | `bl #0x48056924` | `sub_48056924` (`0x48056924`) | Special boot-mode check | **INFERRED** |
| `inferred_boot_mode_select` | `0x480038cc` | `bl #0x48056924` | `sub_48056924` (`0x48056924`) | Special boot-mode check | **INFERRED** |
| `inferred_boot_mode_select` | `0x480038da` | `bl #0x48056924` | `sub_48056924` (`0x48056924`) | Special boot-mode check | **INFERRED** |
| `inferred_boot_mode_select` | `0x480038e6` | `bl #0x48007b94` | `sub_48007b94` (`0x48007b94`) | Special boot-mode check | **INFERRED** |
| `inferred_boot_mode_select` | `0x480038f4` | `bl #0x480568f8` | `sub_480568f8` (`0x480568f8`) | Special boot-mode check | **INFERRED** |
| `inferred_boot_mode_select` | `0x4800391a` | `bl #0x48004e24` | `sub_48004e24` (`0x48004e24`) | Special boot-mode check | **INFERRED** |
| `inferred_boot_mode_select` | `0x4800391e` | `bl #0x48007bb8` | `sub_48007bb8` (`0x48007bb8`) | Special boot-mode check | **INFERRED** |
| `inferred_boot_mode_select` | `0x4800393a` | `bl #0x48026f78` | `sub_48026f78` (`0x48026f78`) | Special boot-mode check | **INFERRED** |
| `inferred_boot_linux_from_storage` | `0x48024470` | `After kernel + ramdisk load` | `inferred_boot_linux` (`0x48022674`) | Final handoff to Android Linux kernel (boot_linux) | **INFERRED** |

## 5. Reusable LK Functions for Custom Boot Menu

| Capability | Reusable | Address | ISA | Function | Confidence | Usage Notes |
|---|---|---|---|---|---|---|
| `built_in_3_option_boot_menu` | `False` | `UNKNOWN` | - | `UNKNOWN` | **UNKNOWN** | Not verified statically; Interactive Recovery / Fastboot / Normal menu already present in LK |
| `watchdog_disable_before_menu` | `False` | `UNKNOWN` | - | `UNKNOWN` | **UNKNOWN** | Not located; Called immediately before boot_mode_menu_select to prevent WDT reset while waiting for user input |
| `watchdog_restore_after_menu` | `False` | `UNKNOWN` | - | `UNKNOWN` | **UNKNOWN** | Not located; Called immediately after boot_mode_menu_select to re-enable watchdog protection |
| `framebuffer_text_output` | `False` | `UNKNOWN` | - | `UNKNOWN` | **UNKNOWN** | Not verified statically; Renders menu text directly onto LK display framebuffer |
| `hardware_key_poll` | `False` | `UNKNOWN` | - | `UNKNOWN` | **UNKNOWN** | Not located; Polls hardware buttons (Volume Up / Volume Down) in boot menu |
| `power_key_detect` | `True` | `0x48004d98` | Thumb | `inferred_key_detect` | **INFERRED** | PMIC power button state detection |
| `android_boot_dispatcher` | `True` | `0x48024470` | Thumb | `inferred_boot_linux_from_storage` | **INFERRED** | Loads BOOTIMG or RECOVERY based on g_boot_mode and jumps to boot_linux |
| `fastboot_entry` | `True` | `0x48025a08` | Thumb | `fastboot_init` | **CONFIRMED** | Enters Fastboot protocol when g_boot_mode == FASTBOOT |
| `usb_device_start` | `True` | `0x4804d128` | Thumb | `inferred_usb_udc_init` | **INFERRED** | Starts USB Device Controller for Fastboot communication |
| `kernel_handoff` | `True` | `0x48022674` | Thumb | `inferred_boot_linux` | **INFERRED** | Final ATAGS/FDT setup and jump into Linux kernel |
| `pmic_hardware_init` | `True` | `0x480070dc` | Thumb | `pmic_init` | **CONFIRMED** | Already executed during platform_early_init — DO NOT double-initialize |
| `battery_charging_init` | `True` | `0x480516d0` | Thumb | `inferred_battery_init` | **INFERRED** | Battery CLV / charging init — preserve execution order, DO NOT double-initialize |

## 6. Ranked Safe Integration Point Candidates (No Patch Applied)

### Candidate #1: `MODERN_TEXT_BOOT_MENU`

- **Function:** `app_mt_boot_init` (`0x48024b4c`)
- **Integration Address:** `0x48024c4a` (File Offset: `0x24e4a`, ISA: `Thumb`, Confidence: **CONFIRMED**)
- **Original Bytes / Instruction:** `d3581b68` -> `ldr r3, [r2, r3]; ldr r3, [r3]`
- **Pre-Initialized Hardware:** pmic_init, fb_va
- **Post-Initialized Steps:** check_sw_ocv
- **Preserved Mechanisms:** Complete platform_init (display, text console, keypad, battery, backlight, logo); All early boot-mode checks in the modern boot-mode selector; Kernel power-off charging detection and its early return; Recovery, fastboot, factory, meta, alarm, and other non-normal g_boot_mode values; Existing g_boot_mode dispatch in app_mt_boot_init and mt_boot
- **Rationale:** The modern LK profile has no interactive built-in boot_mode_menu_select. The boot application initializer reads g_boot_mode at 0x48024c4a inside 0x48024b4c and dispatches only after platform_init has completed display, backlight, battery and keypad setup. Replacing the two-instruction g_boot_mode load with a 4-byte BL to an injected old-style text menu allows Recovery / Fastboot / Normal selection on normal boot while leaving non-normal modes unchanged.
- **Caveats:** Injected text menu payload is placed in an executable legacy unlock/menu helper code region outside the boot path.; Menu is shown only when g_boot_mode is NORMAL; hardware verification is required.

```asm
    0x48024c2a  002b      cmp      r3, #0                
    0x48024c2c  3dd1      bne      #0x48024caa           
    0x48024c2e  059d      ldr      r5, [sp, #0x14]       
    0x48024c30  2846      mov      r0, r5                
    0x48024c32  12f00ffe  bl       #0x48037854           
    0x48024c36  3c4a      ldr      r2, [pc, #0xf0]       
    0x48024c38  1328      cmp      r0, #0x13             
    0x48024c3a  3c4b      ldr      r3, [pc, #0xf0]       
    0x48024c3c  28bf      it       hs                    
    0x48024c3e  1320      movs     r0, #0x13             
    0x48024c40  0021      movs     r1, #0                
    0x48024c42  7a44      add      r2, pc                
    0x48024c44  2954      strb     r1, [r5, r0]          
    0x48024c46  1561      str      r5, [r2, #0x10]       
    0x48024c48  049a      ldr      r2, [sp, #0x10]       
>>> 0x48024c4a  d358      ldr      r3, [r2, r3]          
    0x48024c4c  1b68      ldr      r3, [r3]              
    0x48024c4e  632b      cmp      r3, #0x63             
    0x48024c50  09d0      beq      #0x48024c66           
    0x48024c52  fff79ffe  bl       #0x48024994           
    0x48024c56  0028      cmp      r0, #0                
    0x48024c58  36d1      bne      #0x48024cc8           
    0x48024c5a  0020      movs     r0, #0                
    0x48024c5c  47f0a2fb  bl       #0x4806c3a4           
    0x48024c60  e8b9      cbnz     r0, #0x48024c9e       
    0x48024c62  fff705fc  bl       #0x48024470           
    0x48024c66  dbf76ffa  bl       #0x48000148           
    0x48024c6a  3148      ldr      r0, [pc, #0xc4]       
```

