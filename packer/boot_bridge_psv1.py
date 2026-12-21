#!/usr/bin/env python3
"""Canon PowerShot V1 (PSV11200 / firmware 1.2.0) AUTOEXEC.BIN boot-bridge packer.

Pure Python 3 standard library implementation (no capstone or external packages).
Generates a resident-capable AUTOEXEC.BIN for PSV1 by:
  1. Verifying the stock 01-Bootable.bin (0xE0100000) prologue & literal pool.
  2. Relocating 01-Bootable.bin[0x000..0x238] to 0x00800100 with Thumb-2 BL veneers
     at 0x00800600 and patched literals (copy+cache helper, shortened SysMem heap,
     and hooked RTOS init task).
  3. Placing an MPIDR + ROM-fingerprint entry stub at 0x00800000 (safely falling
     back to stock 0xE0100001 on non-primary core or firmware mismatch).
  4. Placing the copy + D-cache clean + I-cache invalidate helper at 0x00800400.
  5. Placing the unmodified 01-Bootable.bin[0x000..0x238] fingerprint at 0x00800800.
  6. Placing the resident runtime binary at 0x00801000 (copied to `resident` at boot).
  7. Optionally embedding DRAM sections from 04-CamifBin.bin (CMIF container) at
     their physical DRAM offsets relative to 0x00800000, padded to 512 bytes.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

HERE = Path(__file__).resolve().parent
WORKSPACE_ROOT = HERE.parent
DEFAULT_BOOTABLE = WORKSPACE_ROOT / "PSV11200-decrypted" / "records" / "01-Bootable.bin"
DEFAULT_CAMIF = WORKSPACE_ROOT / "PSV11200-decrypted" / "records" / "04-CamifBin.bin"

LOAD_BASE = 0x00800000
ROM_BASE = 0xE0100000
BOOT_LEN = 0x238
BOOT_WORDS = BOOT_LEN // 4  # 142

RELOC_OFF = 0x100
HELPER_OFF = 0x400
VENEER_OFF = 0x600
VENEER_MAX_BYTES = 0x200
FINGERPRINT_OFF = 0x800
RUNTIME_OFF = 0x1000

HEAP_START = 0x002AC788
HEAP_END = 0x003AE988
DEFAULT_RESIDENT = 0x003AD000
DEFAULT_MIN_HEAP_LEN = 0x00080000

STOCK_DCACHE_CLEAN = 0xE072B0C4
STOCK_ICACHE_INV = 0xE072B198
STOCK_MEMCPY_ALIGNED = 0xE072DEB0  # ARM-mode pure leaf (even address, 32-byte burst + pld)
STOCK_MEMCLR = 0xE072DFF0          # Thumb-mode pure leaf (32-byte burst zeroing)
STOCK_L2_CLEAN = 0xE011E6FC
STOCK_INIT_HOOK = 0xE0100287
CAMIF_ROM_BASE = 0xE3E40000
CMIF_MAGIC_U32 = 0x46494D43  # "CMIF"
HASH_SEED = 0x811C9DC5

# Exact entry stub machine code (0x00..0x28), followed by 4 literal words at 0x28..0x38.
ENTRY_STUB_PREFIX = bytes.fromhex(
    "10eeb00f"  # mrc p15, #0, r0, c0, c0, #5
    "10f00f0f"  # tst.w r0, #0xf
    "0cd1"      # bne +0x18 (0x24)
    "0748"      # ldr r0, [pc, #0x1c] -> ROM_BASE (0x28)
    "0749"      # ldr r1, [pc, #0x1c] -> FINGERPRINT (0x2c)
    "8e22"      # movs r2, #0x8e (142 words)
    "50f8043b"  # ldr r3, [r0], #4
    "51f8044b"  # ldr r4, [r1], #4
    "a342"      # cmp r3, r4
    "03d1"      # bne +0x6 (0x24)
    "013a"      # subs r2, #1
    "f7d1"      # bne -0x12 (0x10)
    "dff80cf0"  # ldr.w pc, [pc, #0xc] -> RELOC_ENTRY (0x30)
    "dff80cf0"  # ldr.w pc, [pc, #0xc] -> STOCK_ENTRY (0x34)
)

# Compact entry stub (0x00..0x28), followed by 4 literal words at 0x28..0x38 (56 bytes total).
# Checks MPIDR & 0xf == 0 and XOR-ROR-13 hash over 142 ROM words at 0xE0100000,
# jumping directly via `beq #0x800038` to the relocated boot block at 0x00800038.
ENTRY_COMPACT_PREFIX = bytes.fromhex(
    "10eeb00f10f00f0f0cd1074807498e22"
    "50f8043b59404fea7131013af8d1044b"
    "994209d0dff80cf0"
)

# Exact copy + cache maintenance helper (0x400..0x428), followed by 10 literal words at 0x428..0x450.
HELPER_PREFIX = bytes.fromhex(
    "0948"      # ldr r0, [pc, #0x24] -> src (0x428)
    "0a49"      # ldr r1, [pc, #0x28] -> dst (0x42c)
    "0a4a"      # ldr r2, [pc, #0x28] -> words (0x430)
    "50f8043b"  # ldr r3, [r0], #4
    "41f8043b"  # str r3, [r1], #4
    "013a"      # subs r2, #1
    "f9d1"      # bne -0xe (0x406)
    "0848"      # ldr r0, [pc, #0x20] -> dst (0x434)
    "0849"      # ldr r1, [pc, #0x20] -> bytes (0x438)
    "094b"      # ldr r3, [pc, #0x24] -> dcache_clean|1 (0x43c)
    "9847"      # blx r3
    "0948"      # ldr r0, [pc, #0x24] -> dst (0x440)
    "0949"      # ldr r1, [pc, #0x24] -> bytes (0x444)
    "0a4b"      # ldr r3, [pc, #0x28] -> icache_inv|1 (0x448)
    "9847"      # blx r3
    "dff828f0"  # ldr.w pc, [pc, #0x28] -> cont (0x44c)
    "00bf"      # nop
)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def decode_thumb_bl(hw1: int, hw2: int, pc: int) -> Optional[int]:
    """Decode Thumb-2 T1 BL instruction at `pc` -> even target address, or None."""
    if (hw1 & 0xF800) != 0xF000 or (hw2 & 0xD000) != 0xD000:
        return None
    s_bit = (hw1 >> 10) & 1
    imm10 = hw1 & 0x3FF
    j1 = (hw2 >> 13) & 1
    j2 = (hw2 >> 11) & 1
    imm11 = hw2 & 0x7FF
    i1 = (~(j1 ^ s_bit)) & 1
    i2 = (~(j2 ^ s_bit)) & 1
    imm25 = (s_bit << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1)
    if s_bit:
        imm25 -= 1 << 25
    return (pc + 4 + imm25) & 0xFFFFFFFF


def _encode_thumb_branch_w(pc: int, target: int, hw2_base: int) -> bytes:
    """Encode 32-bit Thumb-2 T1 BL (hw2_base=0xD000) or T4 B.W (hw2_base=0x9000)."""
    delta = target - (pc + 4)
    if delta % 2 != 0 or not (-(1 << 24) <= delta < (1 << 24)):
        raise ValueError(f"Thumb-2 branch out of range: pc={pc:#x} target={target:#x} delta={delta:#x}")
    imm25 = delta & ((1 << 25) - 1)
    s_bit = (imm25 >> 24) & 1
    i1 = (imm25 >> 23) & 1
    i2 = (imm25 >> 22) & 1
    imm10 = (imm25 >> 12) & 0x3FF
    imm11 = (imm25 >> 1) & 0x7FF
    j1 = (~i1 ^ s_bit) & 1
    j2 = (~i2 ^ s_bit) & 1
    hw1 = 0xF000 | (s_bit << 10) | imm10
    hw2 = hw2_base | (j1 << 13) | (j2 << 11) | imm11
    return struct.pack("<HH", hw1, hw2)


def encode_thumb_bl(pc: int, target: int) -> bytes:
    """Encode Thumb-2 T1 BL instruction from `pc` to `target` (even address)."""
    return _encode_thumb_branch_w(pc, target, 0xD000)


def encode_thumb_b_w(pc: int, target: int) -> bytes:
    """Encode Thumb-2 T4 B.W instruction from `pc` to `target` (even address)."""
    return _encode_thumb_branch_w(pc, target, 0x9000)


def _encode_thumb_ldr_lit(pc: int, rd: int, target: int) -> bytes:
    """Encode 16-bit Thumb LDR Rt, [PC, #imm8*4]."""
    diff = target - ((pc + 4) & ~3)
    if not (0 <= rd <= 7) or diff < 0 or diff % 4 != 0 or (diff // 4) > 0xFF:
        raise ValueError(f"Thumb LDR literal out of range: pc={pc:#x} rd=r{rd} target={target:#x}")
    return struct.pack("<H", 0x4800 | (rd << 8) | (diff // 4))


def _encode_thumb_adr(pc: int, rd: int, target: int) -> bytes:
    """Encode 16-bit Thumb ADR Rd, [PC, #imm8*4]."""
    diff = target - ((pc + 4) & ~3)
    if not (0 <= rd <= 7) or diff < 0 or diff % 4 != 0 or (diff // 4) > 0xFF:
        raise ValueError(f"Thumb ADR out of range: pc={pc:#x} rd=r{rd} target={target:#x}")
    return struct.pack("<H", 0xA000 | (rd << 8) | (diff // 4))


def _encode_thumb_cbz(pc: int, rn: int, target: int) -> bytes:
    """Encode 16-bit Thumb CBZ Rn, target."""
    diff = target - (pc + 4)
    if not (0 <= rn <= 7) or not (0 <= diff <= 126) or diff % 2 != 0:
        raise ValueError(f"Thumb CBZ out of range: pc={pc:#x} rn=r{rn} target={target:#x}")
    i_bit = (diff >> 6) & 1
    imm5 = (diff >> 1) & 0x1F
    return struct.pack("<H", 0xB100 | (i_bit << 9) | (imm5 << 3) | rn)


def _encode_thumb_b_cond(pc: int, cond: int, target: int) -> bytes:
    """Encode 16-bit Thumb B<cond> target."""
    diff = target - (pc + 4)
    if not (0 <= cond <= 13) or not (-256 <= diff <= 254) or diff % 2 != 0:
        raise ValueError(f"Thumb B<cond> out of range: pc={pc:#x} cond={cond} target={target:#x}")
    return struct.pack("<H", 0xD000 | (cond << 8) | ((diff >> 1) & 0xFF))


def _encode_thumb_b_uncond(pc: int, target: int) -> bytes:
    """Encode 16-bit Thumb B target."""
    diff = target - (pc + 4)
    if not (-2048 <= diff <= 2046) or diff % 2 != 0:
        raise ValueError(f"Thumb B out of range: pc={pc:#x} target={target:#x}")
    return struct.pack("<H", 0xE000 | ((diff >> 1) & 0x7FF))


def _build_compact_helper(
    helper_off: int,
    *,
    resident: int,
    rt_bytes: int,
    bss_bytes: int,
    cont_va: int,
    veneers: Dict[int, int],
    camif_segs: Optional[List[Tuple[int, int, int]]] = None,
) -> Tuple[bytes, int]:
    """Build compact Thumb-2 boot helper using ROM memcpy_aligned/memclr & existing veneers.

    `camif_segs` when provided is a list of (dram_dst, rom_src, byte_len) tuples.
    Returns (helper_bytes, runtime_off), both 4-byte aligned.
    """
    helper_va = LOAD_BASE + helper_off
    v_memclr = veneers[STOCK_MEMCLR]
    v_dcache = veneers[STOCK_DCACHE_CLEAN]
    v_icache = veneers[STOCK_ICACHE_INV]

    if camif_segs is not None:
        code_len = 0x54
        lit_off = code_len
        lit_bytes = 28
        camif_tbl = b"".join(struct.pack("<III", dst, src, sz) for dst, src, sz in camif_segs) + struct.pack("<I", 0)
        runtime_off = helper_off + code_len + lit_bytes + len(camif_tbl)
    else:
        code_len = 0x2C
        lit_off = code_len
        lit_bytes = 16
        camif_tbl = b""
        runtime_off = helper_off + code_len + lit_bytes

    assert runtime_off % 4 == 0
    runtime_va = LOAD_BASE + runtime_off
    buf = bytearray()

    def pc() -> int:
        return helper_va + len(buf)

    # 1. Copy runtime via ARM-mode memcpy_aligned(resident, runtime_va, rt_bytes) -> returns r0 = resident + rt_bytes
    buf += _encode_thumb_ldr_lit(pc(), 5, helper_va + lit_off + 0)   # ldr r5, L_dst
    buf += _encode_thumb_adr(pc(), 1, runtime_va)                     # adr r1, L_runtime
    buf += _encode_thumb_ldr_lit(pc(), 4, helper_va + lit_off + 4)   # ldr r4, L_rt_bytes
    buf += bytes.fromhex("2846" "2246")                               # mov r0, r5; mov r2, r4
    buf += _encode_thumb_ldr_lit(pc(), 7, helper_va + lit_off + 8)   # ldr r7, L_memcpy (even ARM addr!)
    buf += bytes.fromhex("b847")                                      # blx r7
    # 2. Zero BSS via ROM memclr(resident + rt_bytes, bss_bytes)
    buf += _encode_thumb_ldr_lit(pc(), 1, helper_va + lit_off + 12)  # ldr r1, L_bss_bytes
    buf += bytes.fromhex("6618")                                      # adds r6, r4, r1 (r6 = copy_bytes)
    buf += encode_thumb_bl(pc(), v_memclr)                            # bl v_memclr
    # 3. Clean D-cache & invalidate I-cache for [resident, resident + copy_bytes)
    buf += bytes.fromhex("2846" "3146")                               # mov r0, r5; mov r1, r6
    buf += encode_thumb_bl(pc(), v_dcache)                            # bl v_dcache
    buf += bytes.fromhex("2846" "3146")                               # mov r0, r5; mov r1, r6
    buf += encode_thumb_bl(pc(), v_icache)                            # bl v_icache

    if camif_segs is not None:
        done_va = helper_va + 0x4E
        buf += _encode_thumb_ldr_lit(pc(), 0, helper_va + lit_off + 16)  # ldr r0, L_camif_rom
        buf += bytes.fromhex("0168")                                      # ldr r1, [r0]
        buf += _encode_thumb_ldr_lit(pc(), 2, helper_va + lit_off + 20)  # ldr r2, L_cmif_magic
        buf += bytes.fromhex("9142")                                      # cmp r1, r2
        buf += _encode_thumb_b_cond(pc(), 1, done_va)                     # bne L_done
        buf += _encode_thumb_adr(pc(), 4, helper_va + lit_off + lit_bytes)  # adr r4, L_camif_table
        loop_va = pc()
        buf += bytes.fromhex("07cc")                                      # ldmia r4!, {r0, r1, r2}
        buf += _encode_thumb_cbz(pc(), 0, done_va)                        # cbz r0, L_done
        buf += bytes.fromhex("0546" "1646" "b847")                        # mov r5, r0; mov r6, r2; blx r7
        buf += bytes.fromhex("2846" "3146")                               # mov r0, r5; mov r1, r6
        buf += encode_thumb_bl(pc(), v_dcache)                            # bl v_dcache
        buf += bytes.fromhex("2846" "3146")                               # mov r0, r5; mov r1, r6
        buf += _encode_thumb_ldr_lit(pc(), 3, helper_va + lit_off + 24)  # ldr r3, L_l2clean
        buf += bytes.fromhex("9847")                                      # blx r3
        buf += _encode_thumb_b_uncond(pc(), loop_va)                      # b L_loop
        assert pc() == done_va
        buf += encode_thumb_b_w(pc(), cont_va)                            # b.w cont_va
        buf += bytes.fromhex("00bf")                                      # nop (4-byte align)
        assert len(buf) == code_len
        lits = struct.pack(
            "<IIIIIII",
            resident,
            rt_bytes,
            STOCK_MEMCPY_ALIGNED,
            bss_bytes,
            CAMIF_ROM_BASE,
            CMIF_MAGIC_U32,
            STOCK_L2_CLEAN | 1,
        )
    else:
        buf += encode_thumb_b_w(pc(), cont_va)                            # b.w cont_va
        buf += bytes.fromhex("00bf")                                      # nop (4-byte align)
        assert len(buf) == code_len
        lits = struct.pack("<IIII", resident, rt_bytes, STOCK_MEMCPY_ALIGNED, bss_bytes)

    return bytes(buf) + lits + camif_tbl, runtime_off


def compute_boot_hash(boot_orig: bytes) -> int:
    """Compute 32-bit XOR-ROR-13 hash over little-endian words of `boot_orig`."""
    if len(boot_orig) % 4 != 0:
        raise ValueError("boot_orig length must be a multiple of 4")
    h = HASH_SEED
    for (word,) in struct.iter_unpack("<I", boot_orig):
        h ^= word
        h = ((h >> 13) | ((h << 19) & 0xFFFFFFFF)) & 0xFFFFFFFF
    return h


def parse_cmif_detailed(data: bytes) -> List[Tuple[int, int, int, int, int, bytes]]:
    """Parse CMIF container (04-CamifBin.bin) returning (idx, raw_addr, phys_addr, size, cmif_offset, payload)."""
    if len(data) < 16 or data[:4] != b"CMIF":
        raise ValueError("Invalid CMIF container: missing 'CMIF' magic")
    _, count, _, _ = struct.unpack_from("<4sIII", data, 0)
    header_end = 16 + count * 8
    if len(data) < header_end:
        raise ValueError("Truncated CMIF header")
    cur = (header_end + 15) & ~15
    sections: List[Tuple[int, int, int, int, int, bytes]] = []
    for idx in range(count):
        raw_addr, size = struct.unpack_from("<II", data, 16 + idx * 8)
        if cur + size > len(data):
            raise ValueError(f"CMIF section {idx} exceeds file bounds ({cur + size:#x} > {len(data):#x})")
        payload = data[cur : cur + size]
        phys_addr = raw_addr & 0x7FFFFFFF
        sections.append((idx, raw_addr, phys_addr, size, cur, payload))
        cur = (cur + size + 15) & ~15
    return sections


def parse_cmif(data: bytes) -> List[Tuple[int, int, int, int, bytes]]:
    """Parse CMIF container (04-CamifBin.bin) with 16-byte aligned section payloads."""
    return [(idx, raw_addr, phys_addr, size, payload) for idx, raw_addr, phys_addr, size, _, payload in parse_cmif_detailed(data)]


def _resolve_input_bytes(path: Optional[Path], default_path: Path, label: str) -> Tuple[bytes, Path]:
    target = path if path is not None else default_path
    if not target.is_file():
        raise FileNotFoundError(f"{label} file not found: {target}")
    return target.read_bytes(), target


def _verify_psv1_bootable(boot_orig: bytes) -> None:
    if len(boot_orig) < BOOT_LEN:
        raise ValueError(f"Bootable record too short: {len(boot_orig):#x} < {BOOT_LEN:#x}")
    checks = [
        (0x150, 0xE0100023, "core-0 boot target"),
        (0x208, 0x001AE18B, "SysMem heap start descriptor"),
        (0x220, 0x000FE600, "SysMem heap base"),
        (0x224, 0x00102200, "SysMem heap length"),
        (0x234, STOCK_INIT_HOOK, "stock RTOS init hook"),
    ]
    for off, expected, desc in checks:
        actual = struct.unpack_from("<I", boot_orig, off)[0]
        if actual != expected:
            raise ValueError(
                f"Unexpected PSV1 1.2.0 Bootable signature at {off:#x} ({desc}): "
                f"got {actual:#010x}, expected {expected:#010x}"
            )


def _trim_trailing_zero_words(data: bytes) -> bytes:
    """Trim trailing zero 32-bit words while keeping length a multiple of 4."""
    padded_len = (len(data) + 3) & ~3
    buf = data.ljust(padded_len, b"\x00")
    end = len(buf)
    while end >= 4 and buf[end - 4 : end] == b"\x00\x00\x00\x00":
        end -= 4
    return buf[:end]


def build(
    runtime: bytes,
    init_address: int,
    *,
    resident: int = DEFAULT_RESIDENT,
    bss_end: Optional[int] = None,
    copy_bytes: Optional[int] = None,
    bootable: Optional[bytes] = None,
    camif: Optional[bytes] = None,
    include_camif: bool = True,
    compact: bool = False,
    camif_mode: Optional[str] = None,
    pad_align: int = 0x200,
    min_heap_len: int = DEFAULT_MIN_HEAP_LEN,
) -> Tuple[bytes, Dict[str, object], Dict[str, object]]:
    """Build PSV1 AUTOEXEC.BIN image, manifest, and relocation report."""
    if camif_mode is None:
        if not include_camif:
            resolved_camif_mode = "none"
        elif compact:
            resolved_camif_mode = "rom-copy"
        else:
            resolved_camif_mode = "embed"
    else:
        if camif_mode not in ("embed", "rom-copy", "none"):
            raise ValueError(f"Invalid camif_mode: {camif_mode!r}")
        if not include_camif and camif_mode != "none":
            raise ValueError(f"Conflicting options: include_camif=False and camif_mode={camif_mode!r}")
        resolved_camif_mode = camif_mode

    use_compact = compact or (resolved_camif_mode == "rom-copy")

    if bootable is None:
        boot_bytes, boot_src = _resolve_input_bytes(None, DEFAULT_BOOTABLE, "01-Bootable.bin")
        boot_name = boot_src.name
    else:
        boot_bytes = bootable
        boot_name = "<memory>"

    boot_orig = boot_bytes[:BOOT_LEN]
    _verify_psv1_bootable(boot_orig)

    if resident % 4 != 0:
        raise ValueError(f"resident must be 4-byte aligned, got {resident:#x}")
    if not (HEAP_START + min_heap_len <= resident < HEAP_END):
        raise ValueError(
            f"resident {resident:#x} out of safe range "
            f"[{HEAP_START + min_heap_len:#x}, {HEAP_END:#x})"
        )

    entry_even = init_address & ~1
    if entry_even % 2 != 0 or not (resident <= entry_even < resident + len(runtime)):
        raise ValueError(
            f"init_address {init_address:#x} (even {entry_even:#x}) must lie within "
            f"runtime [{resident:#x}, {resident + len(runtime):#x})"
        )

    if bss_end is None:
        bss_end = HEAP_END
    if not (resident + len(runtime) <= bss_end <= HEAP_END):
        raise ValueError(
            f"bss_end {bss_end:#x} must satisfy "
            f"resident + len(runtime) ({resident + len(runtime):#x}) <= bss_end <= {HEAP_END:#x}"
        )

    if copy_bytes is None:
        copy_bytes = ((bss_end - resident) + 3) & ~3
    if copy_bytes <= 0 or copy_bytes % 4 != 0:
        raise ValueError(f"copy_bytes must be a positive multiple of 4, got {copy_bytes:#x}")
    if len(runtime) > copy_bytes:
        raise ValueError(f"runtime ({len(runtime):#x} B) exceeds copy_bytes ({copy_bytes:#x} B)")
    if resident + copy_bytes > HEAP_END:
        raise ValueError(
            f"resident + copy_bytes ({resident + copy_bytes:#x}) exceeds HEAP_END ({HEAP_END:#x})"
        )

    if pad_align <= 0 or (pad_align & (pad_align - 1)) != 0:
        raise ValueError(f"pad_align must be a positive power of 2, got {pad_align:#x}")

    heap_len = resident - HEAP_START
    copy_words = copy_bytes // 4
    boot_hash = compute_boot_hash(boot_orig)

    # Compute layout offsets
    if use_compact:
        reloc_off = len(ENTRY_COMPACT_PREFIX) + 16  # 0x0038 (4-byte aligned)
        veneer_off = reloc_off + BOOT_LEN           # 0x0270 (4-byte aligned)
    else:
        reloc_off = RELOC_OFF                       # 0x0100
        veneer_off = VENEER_OFF                     # 0x0600

    boot_reloc = bytearray(boot_orig)
    veneers: Dict[int, int] = {}
    fixes: List[Dict[str, str]] = []

    def get_veneer(target_even: int) -> int:
        if target_even not in veneers:
            addr = LOAD_BASE + veneer_off + 8 * len(veneers)
            if not use_compact and addr + 8 > LOAD_BASE + veneer_off + VENEER_MAX_BYTES:
                raise RuntimeError("Veneer table overflow (> 0x200 bytes)")
            veneers[target_even] = addr
        return veneers[target_even]

    for lo, hi in [(0x000, 0x104), (0x154, 0x208)]:
        pos = lo
        while pos < hi:
            hw1 = struct.unpack_from("<H", boot_orig, pos)[0]
            if (hw1 & 0xE000) == 0xE000 and (hw1 & 0x1800) != 0x0000:
                if pos + 4 > hi:
                    raise ValueError(f"Truncated 32-bit Thumb instruction at {pos:#x}")
                hw2 = struct.unpack_from("<H", boot_orig, pos + 2)[0]
                old_pc = ROM_BASE + pos
                new_pc = LOAD_BASE + reloc_off + pos
                tgt = decode_thumb_bl(hw1, hw2, old_pc)
                if tgt is not None and not (ROM_BASE <= tgt < ROM_BASE + BOOT_LEN):
                    veneer_va = get_veneer(tgt)
                    new_insn = encode_thumb_bl(new_pc, veneer_va)
                    boot_reloc[pos : pos + 4] = new_insn
                    fixes.append(
                        {
                            "kind": "bl_veneer",
                            "original": hex(old_pc),
                            "relocated": hex(new_pc),
                            "before": boot_orig[pos : pos + 4].hex(),
                            "after": new_insn.hex(),
                            "target": hex(tgt | 1),
                            "veneer": hex(veneer_va),
                        }
                    )
                pos += 4
            else:
                pos += 2

    if STOCK_DCACHE_CLEAN not in veneers or STOCK_ICACHE_INV not in veneers:
        raise RuntimeError("Expected cache maintenance targets not found in Bootable prologue")
    if use_compact and STOCK_MEMCLR not in veneers:
        raise RuntimeError("Expected memclr target not found in Bootable prologue")

    veneer_bytes = b"".join(
        bytes.fromhex("dff800f0") + struct.pack("<I", tgt | 1) for tgt in veneers
    )

    if use_compact:
        helper_off = veneer_off + len(veneer_bytes)
        assert helper_off % 4 == 0
    else:
        helper_off = HELPER_OFF

    literal_patches = [
        (0x150, LOAD_BASE + helper_off + 1, "copy+cache helper entry"),
        (0x224, heap_len, f"SysMem heap length -> {heap_len:#x} (ends at {resident:#x})"),
        (0x234, entry_even | 1, "RTOS init hook -> resident entry"),
    ]
    for off, new_val, reason in literal_patches:
        old_val = struct.unpack_from("<I", boot_orig, off)[0]
        struct.pack_into("<I", boot_reloc, off, new_val)
        fixes.append(
            {
                "kind": "literal_patch",
                "original": hex(ROM_BASE + off),
                "relocated": hex(LOAD_BASE + reloc_off + off),
                "before": hex(old_val),
                "after": hex(new_val),
                "reason": reason,
            }
        )

    dram_segs: List[Tuple[int, int, int, int, bytes]] = []
    camif_provenance: Optional[Dict[str, object]] = None
    if resolved_camif_mode in ("embed", "rom-copy"):
        if camif is None:
            camif_bytes, camif_src = _resolve_input_bytes(None, DEFAULT_CAMIF, "04-CamifBin.bin")
            camif_name = camif_src.name
        else:
            camif_bytes = camif
            camif_name = "<memory>"

        sections = parse_cmif_detailed(camif_bytes)
        camif_sec_info = []
        for idx, raw_addr, phys_addr, size, cmif_off, payload in sections:
            is_dram = LOAD_BASE <= phys_addr < 0x10000000
            file_off = (phys_addr - LOAD_BASE) if (is_dram and resolved_camif_mode == "embed") else None
            rom_src = (CAMIF_ROM_BASE + cmif_off) if (is_dram and resolved_camif_mode == "rom-copy") else None
            camif_sec_info.append(
                {
                    "index": idx,
                    "raw_addr": hex(raw_addr),
                    "phys_addr": hex(phys_addr),
                    "size": size,
                    "cmif_offset": hex(cmif_off),
                    "mode": resolved_camif_mode if is_dram else "ignored",
                    "file_offset": hex(file_off) if file_off is not None else None,
                    "rom_source": hex(rom_src) if rom_src is not None else None,
                }
            )
            if is_dram:
                if resolved_camif_mode == "rom-copy" and size % 4 != 0:
                    raise ValueError(f"CamifBin section {idx} size ({size:#x}) must be 4-byte aligned for rom-copy")
                dram_segs.append((idx, phys_addr - LOAD_BASE, phys_addr, cmif_off, payload))

        camif_provenance = {
            "mode": resolved_camif_mode,
            "file": camif_name,
            "bytes": len(camif_bytes),
            "sha256": sha256_hex(camif_bytes),
            "sections": camif_sec_info,
        }

    if use_compact:
        entry_stub = ENTRY_COMPACT_PREFIX + struct.pack(
            "<IIII",
            ROM_BASE,
            HASH_SEED,
            boot_hash,
            ROM_BASE + 1,
        )
        rt_stored = _trim_trailing_zero_words(runtime)
        bss_bytes = copy_bytes - len(rt_stored)
        assert bss_bytes >= 0
        cont_va = LOAD_BASE + reloc_off + 0x154
        camif_segs = (
            [(phys_addr, CAMIF_ROM_BASE + cmif_off, len(payload)) for _, _, phys_addr, cmif_off, payload in dram_segs]
            if resolved_camif_mode == "rom-copy"
            else None
        )
        helper_code, runtime_off = _build_compact_helper(
            helper_off,
            resident=resident,
            rt_bytes=len(rt_stored),
            bss_bytes=bss_bytes,
            cont_va=cont_va,
            veneers=veneers,
            camif_segs=camif_segs,
        )
    else:
        entry_stub = ENTRY_STUB_PREFIX + struct.pack(
            "<IIII",
            ROM_BASE,
            LOAD_BASE + FINGERPRINT_OFF,
            LOAD_BASE + reloc_off + 1,
            ROM_BASE + 1,
        )
        rt_stored = runtime
        runtime_off = RUNTIME_OFF
        helper_code = HELPER_PREFIX + struct.pack(
            "<IIIIIIIIII",
            LOAD_BASE + runtime_off,
            resident,
            copy_words,
            resident,
            copy_bytes,
            STOCK_DCACHE_CLEAN | 1,
            resident,
            copy_bytes,
            STOCK_ICACHE_INV | 1,
            LOAD_BASE + reloc_off + 0x154 + 1,
        )

    occupied_end = runtime_off + (len(rt_stored) if use_compact else copy_bytes)

    occupied: List[Tuple[int, int, str]] = [(0, occupied_end, "boot_bridge+runtime")]
    if resolved_camif_mode == "embed":
        for idx, f_off, phys_addr, _, payload in dram_segs:
            seg_end = f_off + len(payload)
            for o_start, o_end, o_name in occupied:
                if not (seg_end <= o_start or f_off >= o_end):
                    raise ValueError(
                        f"CamifBin section {idx} ({f_off:#x}..{seg_end:#x}) overlaps {o_name} ({o_start:#x}..{o_end:#x})"
                    )
            occupied.append((f_off, seg_end, f"camif_sec_{idx}@{phys_addr:#x}"))

    max_end = max(end for _, end, _ in occupied)
    total_size = (max_end + pad_align - 1) & ~(pad_align - 1)
    image = bytearray(total_size)

    image[0 : len(entry_stub)] = entry_stub
    image[reloc_off : reloc_off + BOOT_LEN] = boot_reloc
    image[helper_off : helper_off + len(helper_code)] = helper_code
    image[veneer_off : veneer_off + len(veneer_bytes)] = veneer_bytes
    if not use_compact:
        image[FINGERPRINT_OFF : FINGERPRINT_OFF + BOOT_LEN] = boot_orig
    image[runtime_off : runtime_off + len(rt_stored)] = rt_stored
    if resolved_camif_mode == "embed":
        for _, f_off, _, _, payload in dram_segs:
            image[f_off : f_off + len(payload)] = payload

    out_bytes = bytes(image)
    manifest: Dict[str, object] = {
        "status": "psv1-boot-bridge-image",
        "layout_mode": "compact" if use_compact else "legacy",
        "camif_mode": resolved_camif_mode,
        "camera": "Canon PowerShot V1",
        "firmware": "1.2.0 (PSV11200)",
        "architecture": "ARMv7-R Thumb-2",
        "load_base": hex(LOAD_BASE),
        "bootable": {
            "file": boot_name,
            "bytes": len(boot_bytes),
            "sha256": sha256_hex(boot_bytes),
            "rom_base": hex(ROM_BASE),
            "prologue_bytes": BOOT_LEN,
            "prologue_xor_ror13_hash": hex(boot_hash),
        },
        "camif": camif_provenance,
        "resident": {
            "start": hex(resident),
            "bss_end": hex(bss_end),
            "copy_bytes": copy_bytes,
            "copy_words": copy_words,
            "runtime_bytes": len(runtime),
            "rt_stored_bytes": len(rt_stored),
            "bss_zeroed_bytes": copy_bytes - len(rt_stored),
            "init_entry": hex(entry_even | 1),
        },
        "heap": {
            "start": hex(HEAP_START),
            "original_end": hex(HEAP_END),
            "new_end": hex(resident),
            "new_length": hex(heap_len),
        },
        "bridge": {
            "entry_stub_offset": hex(0),
            "relocated_boot_offset": hex(reloc_off),
            "helper_offset": hex(helper_off),
            "veneer_offset": hex(veneer_off),
            "fingerprint_offset": None if use_compact else hex(FINGERPRINT_OFF),
            "runtime_offset": hex(runtime_off),
            "stock_dcache_clean": hex(STOCK_DCACHE_CLEAN | 1),
            "stock_icache_inv": hex(STOCK_ICACHE_INV | 1),
            "stock_memcpy_aligned": hex(STOCK_MEMCPY_ALIGNED) if use_compact else None,
            "stock_memclr": hex(STOCK_MEMCLR | 1) if use_compact else None,
            "stock_l2_clean": hex(STOCK_L2_CLEAN | 1) if resolved_camif_mode == "rom-copy" else None,
            "stock_init_hook": hex(STOCK_INIT_HOOK),
        },
        "files": [
            {
                "file": "AUTOEXEC.BIN",
                "size": len(out_bytes),
                "sha256": sha256_hex(out_bytes),
            }
        ],
    }
    relocations: Dict[str, object] = {
        "instructions_and_literals": fixes,
        "veneers": {hex(k | 1): hex(v) for k, v in veneers.items()},
    }
    return out_bytes, manifest, relocations


def write_package(
    runtime: bytes,
    init_address: int,
    out: Path,
    *,
    resident: int = DEFAULT_RESIDENT,
    bss_end: Optional[int] = None,
    copy_bytes: Optional[int] = None,
    bootable: Optional[bytes] = None,
    camif: Optional[bytes] = None,
    include_camif: bool = True,
    compact: bool = False,
    camif_mode: Optional[str] = None,
    pad_align: int = 0x200,
    min_heap_len: int = DEFAULT_MIN_HEAP_LEN,
    force: bool = False,
) -> Dict[str, object]:
    image, manifest, relocations = build(
        runtime,
        init_address,
        resident=resident,
        bss_end=bss_end,
        copy_bytes=copy_bytes,
        bootable=bootable,
        camif=camif,
        include_camif=include_camif,
        compact=compact,
        camif_mode=camif_mode,
        pad_align=pad_align,
        min_heap_len=min_heap_len,
    )
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    contents = {
        "AUTOEXEC.BIN": image,
        "boot-bridge-manifest.json": (json.dumps(manifest, indent=2) + "\n").encode("utf-8"),
        "boot-bridge-relocations.json": (json.dumps(relocations, indent=2) + "\n").encode("utf-8"),
    }
    if not force:
        for name, data in contents.items():
            dest = out / name
            if dest.exists() and dest.read_bytes() != data:
                raise FileExistsError(f"Refusing to overwrite different file (use --force): {dest}")
    for name, data in contents.items():
        (out / name).write_bytes(data)
    return manifest


def parse_int(value: str) -> int:
    return int(value, 0)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path, required=True, help="Compiled Thumb-2 runtime.bin")
    parser.add_argument("--entry", type=parse_int, required=True, help="Init entry address inside resident")
    parser.add_argument(
        "--resident",
        type=parse_int,
        default=DEFAULT_RESIDENT,
        help=f"Resident RAM base address (default {DEFAULT_RESIDENT:#x})",
    )
    parser.add_argument(
        "--bss-end",
        type=parse_int,
        default=None,
        help=f"End of runtime BSS in RAM (default {HEAP_END:#x})",
    )
    parser.add_argument(
        "--copy-bytes",
        type=parse_int,
        default=None,
        help="Explicit byte count copied+flushed by helper (default aligned bss_end - resident)",
    )
    parser.add_argument(
        "--bootable",
        type=Path,
        default=None,
        help=f"Path to 01-Bootable.bin (default {DEFAULT_BOOTABLE})",
    )
    parser.add_argument(
        "--camif",
        type=Path,
        default=None,
        help=f"Path to 04-CamifBin.bin (default {DEFAULT_CAMIF})",
    )
    parser.add_argument(
        "--compact",
        action="store_true",
        help="Use compact bridge layout (~3.5 KiB total; defaults camif-mode to rom-copy)",
    )
    parser.add_argument(
        "--camif-mode",
        choices=("embed", "rom-copy", "none"),
        default=None,
        help="How to handle 04-CamifBin.bin DRAM sections (embed, rom-copy, or none)",
    )
    parser.add_argument(
        "--no-camif",
        action="store_true",
        help="Do not embed or copy 04-CamifBin.bin DRAM segments (same as --camif-mode none)",
    )
    parser.add_argument(
        "--pad-align",
        type=parse_int,
        default=0x200,
        help="Output file alignment in bytes (default 0x200)",
    )
    parser.add_argument(
        "--min-heap",
        type=parse_int,
        default=DEFAULT_MIN_HEAP_LEN,
        help=f"Minimum SysMem heap size preserved (default {DEFAULT_MIN_HEAP_LEN:#x})",
    )
    parser.add_argument("--out", type=Path, required=True, help="Output directory")
    parser.add_argument("--force", action="store_true", help="Overwrite existing differing files")
    args = parser.parse_args(argv)

    if args.no_camif and args.camif_mode is not None and args.camif_mode != "none":
        parser.error(f"--no-camif conflicts with --camif-mode {args.camif_mode}")

    camif_mode = "none" if args.no_camif else args.camif_mode
    need_camif = (camif_mode in ("embed", "rom-copy")) or (camif_mode is None)

    boot_bytes, _ = _resolve_input_bytes(args.bootable, DEFAULT_BOOTABLE, "01-Bootable.bin")
    camif_bytes: Optional[bytes] = None
    if need_camif:
        camif_bytes, _ = _resolve_input_bytes(args.camif, DEFAULT_CAMIF, "04-CamifBin.bin")

    manifest = write_package(
        args.runtime.read_bytes(),
        args.entry,
        args.out,
        resident=args.resident,
        bss_end=args.bss_end,
        copy_bytes=args.copy_bytes,
        bootable=boot_bytes,
        camif=camif_bytes,
        include_camif=not args.no_camif,
        compact=args.compact,
        camif_mode=camif_mode,
        pad_align=args.pad_align,
        min_heap_len=args.min_heap,
        force=args.force,
    )
    print(json.dumps({"status": manifest["status"], "files": manifest["files"]}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
