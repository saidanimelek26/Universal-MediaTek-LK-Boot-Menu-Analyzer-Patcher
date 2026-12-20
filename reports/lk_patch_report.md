# MediaTek LK Patch Verification Report

- **Mode:** `PATCH GENERATED & STATICALLY VALIDATED`
- **Success:** `True`
- **Timestamp (UTC):** `2026-12-20T21:50:55Z`

## 1. File Integrity & Checksums

- **Original Binary:** `C:\Users\d\Documents\Projet par défaut\Universal-MediaTek-LK-Boot-Menu-Analyzer-Patcher\lk_b.img` (`4,194,304` bytes)
- **Original SHA-256:** `c62f6b776e9b006e4f999df87b1a3f5f233dd18fc2aa64ca06db21d972b2150a`
- **Original MD5:** `706810f1f3c65d84a7c2c09e160d6572`
- **Automatic Backup:** `C:\Users\d\Documents\Projet par défaut\Universal-MediaTek-LK-Boot-Menu-Analyzer-Patcher\output\backups\lk_b_c62f6b77.orig.bak`
- **Patched Binary:** `C:\Users\d\Documents\Projet par défaut\Universal-MediaTek-LK-Boot-Menu-Analyzer-Patcher\output\lk_b_vivid_emerald_wrap.bin` (`4,194,304` bytes)
- **Patched SHA-256:** `9fc2a2dee5a3ecb807a859c22ef2588ccf4ccde205b4f9d02c1bb84ca33a11fb`
- **Patched MD5:** `4b98bc811cd0322dbe30d602de05fed0`

## 2. Patch Site & Byte Modification

- **Integration VA:** `0x4c4297c6`
- **File Offset:** `0x299c6`
- **ISA State:** `Thumb`
- **Original Bytes:** `d3581b68`
- **Replacement Bytes:** `e2f779fd`
- **Total Changed Bytes:** `1114`

## 3. Disassembly Comparison (Before vs After)

### Before Patch
```asm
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
```

### After Patch
```asm
    0x4c4297ba  7844      add      r0, pc
    0x4c4297bc  16f064f9  bl       #0x4c43fa88
    0x4c4297c0  50bb      cbnz     r0, #0x4c429818
    0x4c4297c2  4b4b      ldr      r3, [pc, #0x12c]
    0x4c4297c4  0c9a      ldr      r2, [sp, #0x30]
>>> 0x4c4297c6  e2f779fd  bl       #0x4c40c2bc
    0x4c4297ca  632b      cmp      r3, #0x63
    0x4c4297cc  09d0      beq      #0x4c4297e2
    0x4c4297ce  05f05ff9  bl       #0x4c42ea90
    0x4c4297d2  fff7cdfe  bl       #0x4c429570
    0x4c4297d6  0020      movs     r0, #0
```

### Extra Patch Regions

| Name | Address | File Offset | Size | Replacement SHA-256 |
|---|---|---|---|---|
| `modern_text_boot_menu_payload` | `0x4c40c2b8` | `0xc4b8` | `1136` B | `605ac465f402a9528c960ed58bf2d90689e11af1e9260ba200d53197116afbe0` |

## 4. Static Validation Checks

| Check | Passed | Detail |
|---|---|---|
| `binary_size_preserved` | `True` | pre-bypass original=4194304 bytes, patched=4194304 bytes; final image with cert2 bypass=4194304 bytes (+0 B from cert2 wrap bypass); 960 B of bypass growth absorbed by trimming trailing zero padding |
| `only_target_range_modified` | `True` | changed_bytes=1114 inside [0x299c6, 0x299ca), [0xc4b8, 0xc928) |
| `post_patch_instruction_boundary_valid` | `True` | decoded `bl #0x4c40c2bc` |
| `neighboring_instructions_intact` | `True` | Verified instructions before and after patch site remained aligned and unmodified |
| `extra_cave_payload_written` | `True` | modern_text_boot_menu_payload @ 0x4c40c2b8 (1136 B) |
| `cert2_secure_boot_bypass_applied` | `True` | mode=wrap; bypassed partitions: lk [lk (957->1919 B)]; image 4194304->4194304 B (+0 B, 960 B absorbed from trailing zero padding); partition payloads and untouched certs re-verified after rebuild |

## 5. Cert2 Secure-Boot Certificate Bypass

- **State:** `APPLIED TO OUTPUT IMAGE`
- **Requested Mode:** `wrap`
- **Effective Mode:** `wrap`
- **Status:** `bypassed`
- **Applied:** `True`
- **Structure Re-verified After Rebuild:** `True`
- **Image Size (pre-bypass -> final):** `4,194,304` -> `4,194,304` B (`+0` B)
- **Target Partition:** `lk`
- **Bypassed Partitions:** `lk`
- **Final Image SHA-256:** `9fc2a2dee5a3ecb807a859c22ef2588ccf4ccde205b4f9d02c1bb84ca33a11fb`

| Partition | Status | Cert2 | Cert2 Size (old -> new) | Partition Data SHA-256 | Structure Verified | Note |
|---|---|---|---|---|---|---|
| `lk` | `bypassed` | `cert2` | 957 -> 1919 B | `9ad6e4ac1343ba9648e2a42a777293ca722aaba53657220e734c69cc37496db9` | `True` | BIT STRING (962 B) wraps the original 957 B cert2 followed by a 957 B re-encoded cert2 carrying matching hashes |
| `lk_main_dtb` | `already_matching` | `cert2` | 957 -> 957 B | `a72c59a584a8ff6072338a15d3aace0298ffc12b8f191707ddfeb9601d52c7ba` | `n/a` | cert2 digests already match this partition; left untouched |

- **Note:** 960 B of cert2 bypass growth absorbed by trimming trailing zero padding; image size stays 4,194,304 B
- **Note:** cert2 wrap bypass applied to: lk (4,194,304 B -> 4,194,304 B, delta +0 B)

## 6. Verification Stage Status

1. **Analysis Completed:** `True`
2. **Patch Generated:** `True`
3. **Patch Statically Validated:** `True`
4. **Emulator Tested:** `False` _(Not performed by static tool)_
5. **Physical Hardware Boot-Tested:** `False` _(Not performed by static tool)_
