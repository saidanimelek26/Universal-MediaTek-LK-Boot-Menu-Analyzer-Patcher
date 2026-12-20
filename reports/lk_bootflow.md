# MediaTek LK Phase Two: Boot Flow Reconstruction & Integration Analysis

- **Target Binary:** `C:\Users\d\Documents\Projet par défaut\Universal-MediaTek-LK-Boot-Menu-Analyzer-Patcher\lk_b.img`
- **SHA-256:** `c62f6b776e9b006e4f999df87b1a3f5f233dd18fc2aa64ca06db21d972b2150a` (read-only, untouched)
- **Architecture / ISA:** `ARM32` / `ARM+Thumb`
- **Base Address:** `0x4c400000` (**CONFIRMED**)
- **Summary:** Recommended Phase 2 integration strategy: MODERN_TEXT_BOOT_MENU at 0x4c4297c6 (file offset 0x299c6) inside app_mt_boot_init [Thumb, CONFIRMED]. g_boot_mode=0x4c57b5a8 [CONFIRMED] (FASTBOOT=99, RECOVERY=2).

## 1. Visual Execution Flow

```mermaid
flowchart TD
    S1["1. _start @ 0x4c400000 [CONFIRMED]"]
    S2["2. kmain @ 0x4c42485c [CONFIRMED]"]
    S3["3. bootstrap2 @ 0x4c4247ec [CONFIRMED]"]
    S4["4. platform_init @ 0x4c4029a8 [CONFIRMED]"]
    S4A["4a. inferred_boot_mode_select @ 0x4c403554 [INFERRED]"]
    S4B["4b. boot_menu_gate [UNKNOWN]"]
    S4M["Built-in Menu: boot_mode_menu_select [UNKNOWN]"]
    S5["5. inferred_apps_init @ 0x4c425ea8 [INFERRED]"]
    S6["6. app_mt_boot_init @ 0x4c4295c8 [CONFIRMED]"]
    FB["Fastboot: fastboot_init @ 0x4c42aae4 [CONFIRMED]"]
    BLFS["Storage Load: boot_linux_from_storage [UNKNOWN]"]
    REC["Recovery Load: recovery_load [UNKNOWN]"]
    KERN["Kernel Handoff: inferred_boot_linux @ 0x4c426da4 [INFERRED]"]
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
  [1] _start @ 0x4c400000 [CONFIRMED]
        |
  [2] kmain @ 0x4c42485c [CONFIRMED]  (platform_early_init -> PMIC / UART / WDT)
        |
  [3] bootstrap2 @ 0x4c4247ec [CONFIRMED]
        |
  [4] platform_init @ 0x4c4029a8 [CONFIRMED]
        |   (Storage -> ENV -> Display/Logo -> Keypad/Backlight)
        +--> [4a] inferred_boot_mode_select @ 0x4c403554 [INFERRED]
        |          +--> [4b] boot_menu_gate [UNKNOWN]
        |          |          +--> boot_mode_menu_select [UNKNOWN]
        |          |               sets g_boot_mode (0x4c57b5a8): Recovery=2 / Fastboot=99 / Normal=0
        |   (Post boot_mode_select: battery_init / CLV / show_logo)
        |
  [5] inferred_apps_init @ 0x4c425ea8 [INFERRED]
        |
  [6] app_mt_boot_init @ 0x4c4295c8 [CONFIRMED]
        +--> if g_boot_mode == 99 (FASTBOOT):
        |       fastboot_init @ 0x4c42aae4 [CONFIRMED] -> udc_start
        |
        +--> else:
                boot_linux_from_storage [UNKNOWN]
                  +--> if g_boot_mode == 2 (RECOVERY): recovery_load [UNKNOWN]
                  +--> else (NORMAL SYSTEM):               mboot_android_load_bootimg_hdr
                  |
                inferred_boot_linux @ 0x4c426da4 [INFERRED] (Final Linux Kernel Handoff)
========================================================================
```

## 2. Boot Mode State Variable (`g_boot_mode`)

- **GOT / Reference Address:** `0x4c5784c8`
- **Resolved Variable Address:** `0x4c57b5a8` (**CONFIRMED**)
- **Mode Values:** `NORMAL=0`, `RECOVERY=2`, `FASTBOOT=99`, `DOWNLOAD=None`
- **Writer Functions:** `0x4c403554`
- **Reader Functions:** `0x4c4295c8`, `0x4c42c968`

## 3. Hardware Initialization Timeline Relative to `boot_mode_select`

| Order | Relative Timing | Step Label | Target Address | Target Function | Call Site |
|---|---|---|---|---|---|
| 1 | **BEFORE** | `pmic_init` | `0x4c41cc44` | `pmic_init` | `0x4c4027be` |
| 2 | **BEFORE** | `fb_va` | `0x4c4008cc` | `fb_va` | `0x4c402b56` |
| 3 | **AT** | `boot_mode_select` | `0x4c403554` | `inferred_boot_mode_select` | `0x4c402bbe` |

## 4. Boot-Mode Decision Branches

| Function | Instruction VA | Condition | Target | Outcome | Confidence |
|---|---|---|---|---|---|
| `inferred_boot_mode_select` | `0x4c403562` | `bl #0x4c435ec8` | `vmalloc_start` (`0x4c435ec8`) | Special boot-mode check | **INFERRED** |
| `inferred_boot_mode_select` | `0x4c403568` | `bl #0x4c438a94` | `sub_4c438a94` (`0x4c438a94`) | Special boot-mode check | **INFERRED** |
| `inferred_boot_mode_select` | `0x4c403570` | `bl #0x4c423f64` | `sub_4c423f64` (`0x4c423f64`) | Special boot-mode check | **INFERRED** |
| `inferred_boot_mode_select` | `0x4c40357c` | `bl #0x4c41ddd8` | `sub_4c41ddd8` (`0x4c41ddd8`) | Special boot-mode check | **INFERRED** |
| `inferred_boot_mode_select` | `0x4c40358a` | `bl #0x4c45f5cc` | `sub_4c45f5cc` (`0x4c45f5cc`) | Special boot-mode check | **INFERRED** |
| `inferred_boot_mode_select` | `0x4c4035ae` | `bl #0x4c404540` | `sub_4c404540` (`0x4c404540`) | Special boot-mode check | **INFERRED** |
| `inferred_boot_mode_select` | `0x4c4035b2` | `bl #0x4c41ddfc` | `sub_4c41ddfc` (`0x4c41ddfc`) | Special boot-mode check | **INFERRED** |
| `inferred_boot_mode_select` | `0x4c4035c0` | `bl #0x4c4309e4` | `sub_4c4309e4` (`0x4c4309e4`) | Special boot-mode check | **INFERRED** |
| `inferred_boot_mode_select` | `0x4c4035de` | `b.w #0x4c45f804` | `sub_4c45f804` (`0x4c45f804`) | Fallback boot-mode check (recovery/normal boot) | **INFERRED** |
| `inferred_boot_mode_select` | `0x4c4035ea` | `bl #0x4c45f804` | `sub_4c45f804` (`0x4c45f804`) | Special boot-mode check | **INFERRED** |
| `inferred_boot_mode_select` | `0x4c4035f0` | `bl #0x4c45f340` | `sub_4c45f340` (`0x4c45f340`) | Special boot-mode check | **INFERRED** |
| `inferred_boot_mode_select` | `0x4c4035f8` | `bl #0x4c4240a0` | `sub_4c4240a0` (`0x4c4240a0`) | Special boot-mode check | **INFERRED** |
| `inferred_boot_mode_select` | `0x4c403616` | `bl #0x4c4044b4` | `inferred_key_detect` (`0x4c4044b4`) | Special boot-mode check | **INFERRED** |
| `inferred_boot_mode_select` | `0x4c403636` | `bl #0x4c4044b4` | `inferred_key_detect` (`0x4c4044b4`) | Special boot-mode check | **INFERRED** |

## 5. Reusable LK Functions for Custom Boot Menu

| Capability | Reusable | Address | ISA | Function | Confidence | Usage Notes |
|---|---|---|---|---|---|---|
| `built_in_3_option_boot_menu` | `False` | `UNKNOWN` | - | `UNKNOWN` | **UNKNOWN** | Not verified statically; Interactive Recovery / Fastboot / Normal menu already present in LK |
| `watchdog_disable_before_menu` | `False` | `UNKNOWN` | - | `UNKNOWN` | **UNKNOWN** | Not located; Called immediately before boot_mode_menu_select to prevent WDT reset while waiting for user input |
| `watchdog_restore_after_menu` | `False` | `UNKNOWN` | - | `UNKNOWN` | **UNKNOWN** | Not located; Called immediately after boot_mode_menu_select to re-enable watchdog protection |
| `framebuffer_text_output` | `False` | `UNKNOWN` | - | `UNKNOWN` | **UNKNOWN** | Not verified statically; Renders menu text directly onto LK display framebuffer |
| `hardware_key_poll` | `False` | `UNKNOWN` | - | `UNKNOWN` | **UNKNOWN** | Not located; Polls hardware buttons (Volume Up / Volume Down) in boot menu |
| `power_key_detect` | `True` | `0x4c4044b4` | Thumb | `inferred_key_detect` | **INFERRED** | PMIC power button state detection |
| `android_boot_dispatcher` | `False` | `UNKNOWN` | - | `UNKNOWN` | **UNKNOWN** | Not located; Loads BOOTIMG or RECOVERY based on g_boot_mode and jumps to boot_linux |
| `fastboot_entry` | `True` | `0x4c42aae4` | Thumb | `fastboot_init` | **CONFIRMED** | Enters Fastboot protocol when g_boot_mode == FASTBOOT |
| `usb_device_start` | `True` | `0x4c458398` | Thumb | `inferred_usb_udc_init` | **INFERRED** | Starts USB Device Controller for Fastboot communication |
| `kernel_handoff` | `True` | `0x4c426da4` | Thumb | `inferred_boot_linux` | **INFERRED** | Final ATAGS/FDT setup and jump into Linux kernel |
| `pmic_hardware_init` | `True` | `0x4c41cc44` | Thumb | `pmic_init` | **CONFIRMED** | Already executed during platform_early_init — DO NOT double-initialize |
| `battery_charging_init` | `True` | `0x4c45d668` | Thumb | `inferred_battery_init` | **INFERRED** | Battery CLV / charging init — preserve execution order, DO NOT double-initialize |

## 6. Ranked Safe Integration Point Candidates (No Patch Applied)

### Candidate #1: `MODERN_TEXT_BOOT_MENU`

- **Function:** `app_mt_boot_init` (`0x4c4295c8`)
- **Integration Address:** `0x4c4297c6` (File Offset: `0x299c6`, ISA: `Thumb`, Confidence: **CONFIRMED**)
- **Original Bytes / Instruction:** `d3581b68` -> `ldr r3, [r2, r3]; ldr r3, [r3]`
- **Pre-Initialized Hardware:** pmic_init, fb_va
- **Post-Initialized Steps:** _None_
- **Preserved Mechanisms:** Complete platform_init (display, text console, keypad, battery, backlight, logo); All early boot-mode checks in the modern boot-mode selector; Kernel power-off charging detection and its early return; Recovery, fastboot, factory, meta, alarm, and other non-normal g_boot_mode values; Existing g_boot_mode dispatch in app_mt_boot_init and mt_boot
- **Rationale:** The modern LK profile has no interactive built-in boot_mode_menu_select. The boot application initializer reads g_boot_mode at 0x4c4297c6 inside 0x4c4295c8 and dispatches only after platform_init has completed display, backlight, battery and keypad setup. Replacing the two-instruction g_boot_mode load with a 4-byte BL to an injected old-style text menu allows Recovery / Fastboot / Normal selection on normal boot while leaving non-normal modes unchanged.
- **Caveats:** Injected text menu payload is placed in an executable legacy unlock/menu helper code region outside the boot path.; Menu is shown only when g_boot_mode is NORMAL; hardware verification is required.

```asm
    0x4c4297a6  0246      mov      r2, r0                
    0x4c4297a8  1328      cmp      r0, #0x13             
    0x4c4297aa  4f49      ldr      r1, [pc, #0x13c]      
    0x4c4297ac  4f48      ldr      r0, [pc, #0x13c]      
    0x4c4297ae  28bf      it       hs                    
    0x4c4297b0  1322      movs     r2, #0x13             
    0x4c4297b2  7b44      add      r3, pc                
    0x4c4297b4  b454      strb     r4, [r6, r2]          
    0x4c4297b6  7944      add      r1, pc                
    0x4c4297b8  1e61      str      r6, [r3, #0x10]       
    0x4c4297ba  7844      add      r0, pc                
    0x4c4297bc  16f064f9  bl       #0x4c43fa88           
    0x4c4297c0  50bb      cbnz     r0, #0x4c429818       
    0x4c4297c2  4b4b      ldr      r3, [pc, #0x12c]      
    0x4c4297c4  0c9a      ldr      r2, [sp, #0x30]       
>>> 0x4c4297c6  d358      ldr      r3, [r2, r3]          
    0x4c4297c8  1b68      ldr      r3, [r3]              
    0x4c4297ca  632b      cmp      r3, #0x63             
    0x4c4297cc  09d0      beq      #0x4c4297e2           
    0x4c4297ce  05f05ff9  bl       #0x4c42ea90           
    0x4c4297d2  fff7cdfe  bl       #0x4c429570           
    0x4c4297d6  0020      movs     r0, #0                
    0x4c4297d8  48f05cfc  bl       #0x4c472094           
    0x4c4297dc  b0b9      cbnz     r0, #0x4c42980c       
    0x4c4297de  fff7c7fb  bl       #0x4c428f70           
    0x4c4297e2  d6f7b1fc  bl       #0x4c400148           
    0x4c4297e6  4348      ldr      r0, [pc, #0x10c]      
```

