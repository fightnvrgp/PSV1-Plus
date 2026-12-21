#!/usr/bin/env python3
"""Build an extended PSV1 V1Flash MMU-patch runtime + compact AUTOEXEC.BIN.

Preserves the hardware-proven V1Flash engine (0x003AD000..0x003AD790) and
rebuilds its deduplicated value pool, patch table, 4 KB shadow page table,
1 MB L1 section table, and BSS pointers so additional ROM/RAM patches can be
added cleanly without exceeding the [0x003AD000, 0x003AE988) window.
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

HERE = Path(__file__).resolve().parent
WORKSPACE = HERE.parent
DEFAULT_REF_AUTOEXEC = WORKSPACE / "AUTOEXEC.BIN"

RESIDENT = 0x003AD000
HEAP_END = 0x003AE988
ENGINE_LEN = 0x790
INIT_ENTRY = 0x003AD629
ROM_BASE = 0xE0100000
RAM_SEG_VA = 0x03000000
RAM_SEG_END = 0x03298FF4
RAM_SEG_ROM = 0xE1D132EC

OLD_PTR_SLOTS: Dict[str, Tuple[int, List[int]]] = {
    "patches_table": (0x003AD828, [0x238, 0x2AC, 0x34C]),
    "num_patches": (0x003AD90C, [0x234, 0x2A8, 0x350]),
    "num_4k_pages": (0x003AD910, [0x210]),
    "num_1mb_sections": (0x003AD914, [0x214]),
    "pages_table": (0x003AD918, [0x228]),
    "sections_table": (0x003AD950, [0x22C]),
    "sync_state": (0x003AD968, [0x4AC, 0x4F4]),
    "l1_mirror": (0x003AD970, [0x224, 0x348]),
}

if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import boot_bridge_psv1 as bridge  # noqa: E402


@dataclass(frozen=True)
class PatchSpec:
    addr: int
    old: bytes
    new: bytes
    desc: str = ""


# Surgical zero-overhead call-site patches for movie recording overlays:
# direct unconditional short branches / immediate return (no redundant cmp/cbnz checks)
REC_LEVEL_GRID_PATCHES: List[PatchSpec] = [
    PatchSpec(
        0xE04D0866,
        bytes.fromhex("dcf10bfa"),
        bytes.fromhex("04e000bf"),
        "Grid (FUN_e04d0848): b #0xe04d0872 (skip both IsMovieRecording & MopGetAnytimeMovieStartState)",
    ),
    PatchSpec(
        0xE04FCAB0,
        bytes.fromhex("b0f1f9f8"),
        bytes.fromhex("02e000bf"),
        "Level + Live IMU (FUN_e04fca4a): b #0xe04fcab8 (skip IsMovieRecordingOrBusy)",
    ),
]

REC_HISTOGRAM_PATCHES: List[PatchSpec] = [
    PatchSpec(
        0xE04FD358,
        bytes.fromhex("aff1a5fc"),
        bytes.fromhex("012010bd"),
        "Histogram LvInfo bit (FUN_e04fd31c): movs r0, #1; pop {r4, pc} (direct return 1)",
    ),
    PatchSpec(
        0xE069BE40,
        bytes.fromhex("10f031ff"),
        bytes.fromhex("02e000bf"),
        "Histogram 0x84/0x85 (FUN_e069a082): b #0xe069be48 (skip IsMovieRecordingOrBusy)",
    ),
    PatchSpec(
        0xE06D3BB6,
        bytes.fromhex("28f2f4fd"),
        bytes.fromhex("18e000bf"),
        "Histogram live-update (PostPropertyToWinSys 0x8005000F): b #0xe06d3bea (do not drop during ShootType==2 movie rec)",
    ),
]

# Still Photo Zebra patches (22 patches, zero runtime CPU overhead):
# 1) ZebraOCC_UpdateDisplay: allow PROP_LIVE_VIEW_MOVIE_SELECT != 0 (Still LV=1 & Movie LV=2)
# 2) Master Menu DAT_e1bb0d44[46] (FuncNo=0x134): mode_mask 0x0100 -> 0x010f (all Still + Movie Creative)
# 3) ParamSubset arr4[g].bitmap_ptr for g=0 (Still), g=2 (Movie Auto, shares bank=0), g=3..5 (Still C1..C3)
STILL_ZEBRA_PATCHES: List[PatchSpec] = [
    PatchSpec(
        0xE07B6046,
        bytes.fromhex("020f01d0"),
        bytes.fromhex("000f01d1"),
        "ZebraOCC_UpdateDisplay: cmp.w fp, #0; bne #0xe07b604e (allow Still LV=1 & Movie LV=2)",
    ),
    PatchSpec(
        0xE1BB0F70,
        bytes.fromhex("00010000"),
        bytes.fromhex("0f010000"),
        "Menu DAT_e1bb0d44[46] FuncNo=0x134 Zebra Settings: mode_mask 0x0100 -> 0x010f (Still + Movie Creative)",
    ),
    *[
        PatchSpec(addr, bytes.fromhex("38d18fe1"), bytes.fromhex("18d18fe1"), f"ZebraOnOff (0x188) arr4[g={g}] bitmap -> 0xE18FD118")
        for g, addr in ((0, 0xE190B028), (2, 0xE190B038), (3, 0xE190B040), (4, 0xE190B048), (5, 0xE190B050))
    ],
    *[
        PatchSpec(addr, bytes.fromhex("38d18fe1"), bytes.fromhex("14d18fe1"), f"ZebraSelect (0x189) arr4[g={g}] bitmap -> 0xE18FD114")
        for g, addr in ((0, 0xE190B09C), (2, 0xE190B0AC), (3, 0xE190B0B4), (4, 0xE190B0BC), (5, 0xE190B0C4))
    ],
    *[
        PatchSpec(addr, bytes.fromhex("0cd18fe1"), bytes.fromhex("20d18fe1"), f"Zebra1Level (0x10000b9) arr4[g={g}] bitmap -> 0xE18FD120")
        for g, addr in ((0, 0xE1916254), (2, 0xE1916264), (3, 0xE191626C), (4, 0xE1916274), (5, 0xE191627C))
    ],
    *[
        PatchSpec(addr, bytes.fromhex("0cd18fe1"), bytes.fromhex("20d18fe1"), f"Zebra2Level (0x10000ba) arr4[g={g}] bitmap -> 0xE18FD120")
        for g, addr in ((0, 0xE19162C8), (2, 0xE19162D8), (3, 0xE19162E0), (4, 0xE19162E8), (5, 0xE19162F0))
    ],
]

# In-place V1Flash engine extension: expands L1 mirror & TTBR1 check from 16 MB (0xE0xxxxxx)
# to 32 MB ([0xE0000000, 0xE2000000)) only when patches target >= 0xE1000000.
V1FLASH_L1_32MB_EDITS: Tuple[Tuple[int, bytes, bytes, str], ...] = (
    (0x06E, bytes.fromhex("1028"), bytes.fromhex("2028"), "l1_mirror init loop: cmp r0, #0x20"),
    (
        0x248,
        bytes.fromhex("15480021154a0b1d442b05d0095891421946f8d000201ce0"),
        bytes.fromhex("15481649202208c88b421ed1112a08bf01f18071013af6d1"),
        "L1 sanity check: verify 32 TTBR1 supersections (0xE00..0xE0F=0xE005D406, 0xE10..0xE1F=0xE105D406)",
    ),
    (0x2CE, bytes.fromhex("4029"), bytes.fromhex("8029"), "TTBR1 clear loop: cmp r1, #0x80"),
    (0x2DA, bytes.fromhex("4021"), bytes.fromhex("8021"), "TTBR1 clear cache clean: movs r1, #0x80"),
    (0x2E8, bytes.fromhex("4028"), bytes.fromhex("8028"), "TTBR1 install loop: cmp r0, #0x80"),
    (0x2F6, bytes.fromhex("4021"), bytes.fromhex("8021"), "TTBR1 install cache clean: movs r1, #0x80"),
)


def _encode_thumb_movw(rd: int, imm16: int) -> bytes:
    """Encode 32-bit Thumb-2 T3 MOVW Rd, #imm16."""
    if not (0 <= rd <= 15) or not (0 <= imm16 <= 0xFFFF):
        raise ValueError(f"MOVW out of range: rd={rd} imm16={imm16:#x}")
    imm4 = (imm16 >> 12) & 0xF
    i_bit = (imm16 >> 11) & 1
    imm3 = (imm16 >> 8) & 0x7
    imm8 = imm16 & 0xFF
    return struct.pack("<HH", 0xF240 | (i_bit << 10) | imm4, (imm3 << 12) | (rd << 8) | imm8)


def _apply_checked_edit(rt: bytearray, off: int, old_b: bytes, new_b: bytes, desc: str) -> None:
    """Verify expected V1Flash engine bytes at `off` and replace them in-place."""
    if len(old_b) != len(new_b):
        raise ValueError(f"Length mismatch for {desc}: {len(old_b)} != {len(new_b)}")
    actual = bytes(rt[off : off + len(old_b)])
    if actual != old_b:
        raise ValueError(
            f"Unexpected V1Flash engine bytes at +{off:#x} ({desc}): "
            f"actual={actual.hex()}, expected={old_b.hex()}"
        )
    rt[off : off + len(new_b)] = new_b


def _apply_l1_32mb_extension(rt: bytearray) -> None:
    """Extend V1Flash L1 coverage from 16 MB (0xE0xxxxxx) to 32 MB ([0xE0000000, 0xE2000000))."""
    for off, old_b, new_b, desc in V1FLASH_L1_32MB_EDITS:
        _apply_checked_edit(rt, off, old_b, new_b, desc)


def extract_original_flash_patches(ref_autoexec: bytes) -> List[PatchSpec]:
    """Extract the 19 original flash-sync patches from reference AUTOEXEC.BIN[0x1000:0x1968]."""
    rt = ref_autoexec[0x1000:0x1968]
    if len(rt) < 0x910:
        raise ValueError("Reference AUTOEXEC.BIN runtime too short")
    num_patches = struct.unpack_from("<I", rt, 0x90C)[0]
    if num_patches != 19:
        raise ValueError(f"Expected 19 original patches, got {num_patches}")
    out: List[PatchSpec] = []
    for i in range(num_patches):
        addr, old_va, new_va = struct.unpack_from("<III", rt, 0x828 + i * 12)
        old_off = old_va - RESIDENT
        new_off = new_va - RESIDENT
        out.append(
            PatchSpec(
                addr=addr,
                old=rt[old_off : old_off + 4],
                new=rt[new_off : new_off + 4],
                desc=f"original_flash[{i}]",
            )
        )
    return out


def verify_patches_against_bootable(patches: List[PatchSpec], bootable: bytes) -> None:
    """Validate patch addresses, uniqueness, alignment, and original bytes in 01-Bootable.bin."""
    seen: set[int] = set()
    for p in patches:
        if p.addr in seen:
            raise ValueError(f"Duplicate patch address: {p.addr:#010x}")
        seen.add(p.addr)
        if len(p.old) != 4 or len(p.new) != 4:
            raise ValueError(f"Patch {p.addr:#010x} old/new must be 4 bytes each")
        if p.addr % 2 != 0:
            raise ValueError(f"Patch {p.addr:#010x} must be at least 2-byte aligned")
        if p.addr >= 0xE0000000:
            if not (0xE0100000 <= p.addr < 0xE2000000):
                raise ValueError(f"ROM patch {p.addr:#010x} outside [0xE0100000, 0xE2000000)")
            if (p.addr & 0xFFF) > 0xFFC:
                raise ValueError(f"ROM patch {p.addr:#010x} crosses 4 KB page boundary")
            off = p.addr - ROM_BASE
            if off + 4 > len(bootable):
                raise ValueError(f"ROM patch {p.addr:#010x} exceeds bootable size ({len(bootable):#x})")
            actual = bootable[off : off + 4]
        elif RAM_SEG_VA <= p.addr < RAM_SEG_END:
            off = (RAM_SEG_ROM - ROM_BASE) + (p.addr - RAM_SEG_VA)
            actual = bootable[off : off + 4]
        else:
            raise ValueError(f"Unsupported patch address {p.addr:#010x}")
        if actual != p.old:
            raise ValueError(
                f"Bootable bytes mismatch at {p.addr:#010x} ({p.desc}): "
                f"actual={actual.hex()}, expected={p.old.hex()}"
            )


def build_extended_runtime(
    engine_code: bytes,
    patches: List[PatchSpec],
    *,
    include_flash_ram_sync: bool = True,
) -> Tuple[bytes, int, Dict[str, object]]:
    """Rebuild V1Flash runtime with arbitrary patch list and updated literal pool pointers."""
    if len(engine_code) != ENGINE_LEN:
        raise ValueError(f"Expected engine_code length {ENGINE_LEN:#x}, got {len(engine_code):#x}")

    rt = bytearray(engine_code)
    for name, (expected_old, offsets) in OLD_PTR_SLOTS.items():
        for off in offsets:
            actual = struct.unpack_from("<I", rt, off)[0]
            if actual != expected_old:
                raise ValueError(
                    f"Unexpected literal at {off:#x} ({name}): "
                    f"got {actual:#010x}, expected {expected_old:#010x}"
                )

    # 1. Deduplicated 4-byte value pool at 0x003AD790
    val_map: Dict[bytes, int] = {}
    val_pool = bytearray()
    for p in patches:
        for blob in (p.old, p.new):
            if blob not in val_map:
                val_map[blob] = RESIDENT + ENGINE_LEN + len(val_pool)
                val_pool.extend(blob)

    # 2. Patch table (N * 12 bytes)
    patches_table_off = ENGINE_LEN + len(val_pool)
    patches_table = bytearray()
    for p in patches:
        patches_table.extend(struct.pack("<III", p.addr, val_map[p.old], val_map[p.new]))

    # 3. Unique sorted 4 KB ROM pages and 1 MB ROM sections
    extended_l1 = any(p.addr >= 0xE1000000 for p in patches)
    if extended_l1:
        _apply_l1_32mb_extension(rt)
    l1_mirror_entries = 32 if extended_l1 else 16
    rom_pages = sorted({p.addr & ~0xFFF for p in patches if p.addr >= 0xE0000000})
    rom_secs = sorted({p.addr & ~0xFFFFF for p in patches if p.addr >= 0xE0000000})
    if len(rom_secs) > l1_mirror_entries:
        raise ValueError(f"Too many 1 MB ROM sections ({len(rom_secs)} > {l1_mirror_entries} l1_mirror slots)")

    # 4. Counts (num_patches, num_4k_pages, num_1mb_sections)
    counts_off = patches_table_off + len(patches_table)
    counts_bytes = struct.pack("<III", len(patches), len(rom_pages), len(rom_secs))

    # 5. Pages table & Sections table
    pages_table_off = counts_off + len(counts_bytes)
    pages_table = b"".join(struct.pack("<II", pg, 0) for pg in rom_pages)
    sections_table_off = pages_table_off + len(pages_table)
    sections_table = b"".join(struct.pack("<II", sec, 0) for sec in rom_secs)

    rt.extend(val_pool)
    rt.extend(patches_table)
    rt.extend(counts_bytes)
    rt.extend(pages_table)
    rt.extend(sections_table)

    # 6. BSS layout (8-byte aligned) and cache-line-aligned flush bound (32-byte aligned)
    bss_start_off = (len(rt) + 7) & ~7
    sync_state_off = bss_start_off
    l1_mirror_off = sync_state_off + 8
    bss_end_used = RESIDENT + l1_mirror_off + l1_mirror_entries * 4
    if bss_end_used > HEAP_END:
        raise ValueError(f"Extended runtime BSS ({bss_end_used:#x}) exceeds HEAP_END ({HEAP_END:#x})")
    bss_clean_end = min(HEAP_END, (bss_end_used + 31) & ~31)
    clean_len = bss_clean_end - RESIDENT

    # 7. Surgical V1Flash engine optimizations (word-copy BBM helper, exact cache flush, optional flash XSync RAM write)
    _apply_checked_edit(
        rt,
        0x2B0,
        bytes.fromhex("2ab111f8013b013a00f8013bf8e77047"),
        bytes.fromhex("2ab151f8043b043a40f8043bf8e77047"),
        "4-byte word-copy helper (4x faster shadow-page & patch copy)",
    )
    _apply_checked_edit(
        rt,
        0x1FC,
        bytes.fromhex("41f68811"),
        _encode_thumb_movw(1, clean_len),
        f"runtime+BSS cache flush length -> {clean_len:#x}",
    )
    if not include_flash_ram_sync:
        _apply_checked_edit(
            rt,
            0x32A,
            bytes.fromhex("0a48902101704ff404514180"),
            bytes.fromhex("00bf" * 6),
            "nop out 0xD900460E flash XSync RAM write in --no-flash mode",
        )

    new_ptrs: Dict[str, int] = {
        "patches_table": RESIDENT + patches_table_off,
        "num_patches": RESIDENT + counts_off,
        "num_4k_pages": RESIDENT + counts_off + 4,
        "num_1mb_sections": RESIDENT + counts_off + 8,
        "pages_table": RESIDENT + pages_table_off,
        "sections_table": RESIDENT + sections_table_off,
        "sync_state": RESIDENT + sync_state_off,
        "l1_mirror": RESIDENT + l1_mirror_off,
    }
    for name, (_, offsets) in OLD_PTR_SLOTS.items():
        for off in offsets:
            struct.pack_into("<I", rt, off, new_ptrs[name])

    # Audit that no unpatched word in engine_code holds a stale table/BSS pointer
    patched_offsets = {off for _, offsets in OLD_PTR_SLOTS.values() for off in offsets}
    stale_targets = {v for v, _ in OLD_PTR_SLOTS.values()}
    for off in range(0, ENGINE_LEN, 4):
        if off in patched_offsets:
            continue
        w = struct.unpack_from("<I", rt, off)[0]
        if w in stale_targets:
            raise AssertionError(f"Stale pointer {w:#010x} left at engine offset {off:#x}")

    meta: Dict[str, object] = {
        "resident": hex(RESIDENT),
        "init_entry": hex(INIT_ENTRY),
        "engine_bytes": ENGINE_LEN,
        "rom_l1_range": "0xE0000000..0xE1FFFFFF" if extended_l1 else "0xE0000000..0xE0FFFFFF",
        "l1_mirror_entries": l1_mirror_entries,
        "value_pool_bytes": len(val_pool),
        "num_patches": len(patches),
        "num_4k_pages": len(rom_pages),
        "num_1mb_sections": len(rom_secs),
        "rom_4k_pages": [hex(x) for x in rom_pages],
        "rom_1mb_sections": [hex(x) for x in rom_secs],
        "pointers": {k: hex(v) for k, v in new_ptrs.items()},
        "bss_end_used": hex(bss_end_used),
        "bss_clean_end": hex(bss_clean_end),
        "runtime_flush_bytes": clean_len,
        "flash_ram_sync_enabled": include_flash_ram_sync,
        "heap_end": hex(HEAP_END),
        "patches": [
            {
                "addr": hex(p.addr),
                "old": p.old.hex(),
                "new": p.new.hex(),
                "desc": p.desc,
            }
            for p in patches
        ],
    }
    return bytes(rt), bss_clean_end, meta


def parse_custom_patch(spec: str) -> PatchSpec:
    parts = spec.split(":")
    if len(parts) != 3:
        raise argparse.ArgumentTypeError(f"Expected ADDR:OLDHEX:NEWHEX, got {spec!r}")
    addr = int(parts[0], 0)
    old = bytes.fromhex(parts[1])
    new = bytes.fromhex(parts[2])
    return PatchSpec(addr=addr, old=old, new=new, desc="custom")


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ref-autoexec", type=Path, default=DEFAULT_REF_AUTOEXEC)
    parser.add_argument("--bootable", type=Path, default=None)
    parser.add_argument("--camif", type=Path, default=None)
    parser.add_argument("--no-flash", action="store_true", help="Omit the 19 original flash-sync patches")
    parser.add_argument("--rec-level-grid", action="store_true", help="Enable Level + Live IMU + Grid during recording")
    parser.add_argument("--rec-histogram", action="store_true", help="Enable Live Histogram during recording")
    parser.add_argument("--still-zebra", action="store_true", help="Enable Zebra stripes in Still Photo modes")
    parser.add_argument("--patch", action="append", default=[], type=parse_custom_patch, help="Extra ADDR:OLDHEX:NEWHEX patch")
    parser.add_argument("--camif-mode", choices=("rom-copy", "embed", "none"), default="rom-copy")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args(argv)

    ref_bytes = args.ref_autoexec.read_bytes()
    boot_bytes, _ = bridge._resolve_input_bytes(args.bootable, bridge.DEFAULT_BOOTABLE, "01-Bootable.bin")
    camif_bytes: Optional[bytes] = None
    if args.camif_mode in ("rom-copy", "embed"):
        camif_bytes, _ = bridge._resolve_input_bytes(args.camif, bridge.DEFAULT_CAMIF, "04-CamifBin.bin")

    patches: List[PatchSpec] = []
    if not args.no_flash:
        patches.extend(extract_original_flash_patches(ref_bytes))
    if args.rec_level_grid:
        patches.extend(REC_LEVEL_GRID_PATCHES)
    if args.rec_histogram:
        patches.extend(REC_HISTOGRAM_PATCHES)
    if args.still_zebra:
        patches.extend(STILL_ZEBRA_PATCHES)
    patches.extend(args.patch)

    if not patches:
        parser.error("No patches selected")

    verify_patches_against_bootable(patches, boot_bytes)
    engine_code = ref_bytes[0x1000 : 0x1000 + ENGINE_LEN]
    rt_bytes, bss_end, patch_meta = build_extended_runtime(
        engine_code,
        patches,
        include_flash_ram_sync=(not args.no_flash),
    )

    manifest = bridge.write_package(
        rt_bytes,
        INIT_ENTRY,
        args.out,
        resident=RESIDENT,
        bss_end=bss_end,
        bootable=boot_bytes,
        camif=camif_bytes,
        include_camif=(args.camif_mode != "none"),
        compact=(args.camif_mode != "embed"),
        camif_mode=args.camif_mode,
        force=args.force,
    )

    patch_manifest_path = args.out / "patch-manifest.json"
    patch_manifest_bytes = (json.dumps(patch_meta, indent=2) + "\n").encode("utf-8")
    if not args.force and patch_manifest_path.exists() and patch_manifest_path.read_bytes() != patch_manifest_bytes:
        raise FileExistsError(f"Refusing to overwrite different file (use --force): {patch_manifest_path}")
    patch_manifest_path.write_bytes(patch_manifest_bytes)

    print(
        json.dumps(
            {
                "status": manifest["status"],
                "num_patches": patch_meta["num_patches"],
                "num_4k_pages": patch_meta["num_4k_pages"],
                "num_1mb_sections": patch_meta["num_1mb_sections"],
                "bss_end_used": patch_meta["bss_end_used"],
                "files": manifest["files"],
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
