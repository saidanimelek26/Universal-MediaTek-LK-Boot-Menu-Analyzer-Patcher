# MediaTek LK Patch Verification Report

- **Mode:** `PATCH GENERATED & STATICALLY VALIDATED`
- **Success:** `True`
- **Timestamp (UTC):** `2026-12-19T21:42:51Z`

## 1. File Integrity & Checksums

- **Original Binary:** `C:\Users\d\Downloads\LineageOS-20-gki\lk.img` (`3,474,352` bytes)
- **Original SHA-256:** `548d867eadc4a46c724e62838406a6488d74f5278b071704eaabdf7e108a043e`
- **Original MD5:** `44149cd0239ef672826f81657dfaea5c`
- **Automatic Backup:** `C:\Users\d\Desktop\mtk_lk_boot_analyzer\output\backups\lk_548d867e.orig.bak`
- **Patched Binary:** `C:\Users\d\Desktop\mtk_lk_boot_analyzer\output\lk_minimal.bin` (`3,474,352` bytes)
- **Patched SHA-256:** `cf9f9695e3f0ee47a6dda53bd9296c2ec6d0a2582f20de089928bdfade886205`
- **Patched MD5:** `2d54b5b605ec07168af913128c47157b`

## 2. Patch Site & Byte Modification

- **Integration VA:** `0x48024c4a`
- **File Offset:** `0x24e4a`
- **ISA State:** `Thumb`
- **Original Bytes:** `d3581b68`
- **Replacement Bytes:** `08f01dfd`
- **Total Changed Bytes:** `406`

## 3. Disassembly Comparison (Before vs After)

### Before Patch
```asm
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
```

### After Patch
```asm
    0x48024c40  0021      movs     r1, #0
    0x48024c42  7a44      add      r2, pc
    0x48024c44  2954      strb     r1, [r5, r0]
    0x48024c46  1561      str      r5, [r2, #0x10]
    0x48024c48  049a      ldr      r2, [sp, #0x10]
>>> 0x48024c4a  08f01dfd  bl       #0x4802d688
    0x48024c4e  632b      cmp      r3, #0x63
    0x48024c50  09d0      beq      #0x48024c66
    0x48024c52  fff79ffe  bl       #0x48024994
    0x48024c56  0028      cmp      r0, #0
    0x48024c58  36d1      bne      #0x48024cc8
```

### Extra Patch Regions

| Name | Address | File Offset | Size | Replacement SHA-256 |
|---|---|---|---|---|
| `modern_text_boot_menu_payload` | `0x4802d688` | `0x2d888` | `416` B | `ec2ca5ee5f151754c0e2be3e0e021fe05be0ba9c6eea15c3ed6cff9754db0ff2` |

## 4. Static Validation Checks

| Check | Passed | Detail |
|---|---|---|
| `binary_size_preserved` | `True` | original=3474352 bytes, patched=3474352 bytes |
| `only_target_range_modified` | `True` | changed_bytes=406 inside [0x24e4a, 0x24e4e), [0x2d888, 0x2da28) |
| `post_patch_instruction_boundary_valid` | `True` | decoded `bl #0x4802d688` |
| `neighboring_instructions_intact` | `True` | Verified instructions before and after patch site remained aligned and unmodified |
| `extra_cave_payload_written` | `True` | modern_text_boot_menu_payload @ 0x4802d688 (416 B) |

## 5. Verification Stage Status

1. **Analysis Completed:** `True`
2. **Patch Generated:** `True`
3. **Patch Statically Validated:** `True`
4. **Emulator Tested:** `False` _(Not performed by static tool)_
5. **Physical Hardware Boot-Tested:** `False` _(Not performed by static tool)_
