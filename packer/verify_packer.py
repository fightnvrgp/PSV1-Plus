#!/usr/bin/env python3
"""Verification suite for psv1_packer (boot_bridge_psv1.py & minimal_build.py)."""

from __future__ import annotations

import hashlib
import json
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
WORKSPACE = HERE.parent
REF_AUTOEXEC = WORKSPACE / "AUTOEXEC.BIN"
REF_SHA256 = "07bfc80b79a936787adcd04e170e3a965f300447b9f45154836293b73f46129c"
REF_SIZE = 33127424

sys.path.insert(0, str(HERE))
import boot_bridge_psv1 as bridge  # noqa: E402
import minimal_build  # noqa: E402


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def run_cli(script: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        capture_output=True,
        text=True,
        check=True,
    )


def test_bit_exact_reconstruction(tmp: Path) -> None:
    ref = REF_AUTOEXEC.read_bytes()
    assert len(ref) == REF_SIZE
    assert sha256(ref) == REF_SHA256

    rt_path = tmp / "ref_runtime.bin"
    rt_path.write_bytes(ref[0x1000:0x1968])
    out_dir = tmp / "out_exact"

    run_cli(
        HERE / "boot_bridge_psv1.py",
        [
            "--runtime",
            str(rt_path),
            "--entry",
            "0x003ad629",
            "--resident",
            "0x003ad000",
            "--bss-end",
            "0x003ae988",
            "--out",
            str(out_dir),
        ],
    )

    built = (out_dir / "AUTOEXEC.BIN").read_bytes()
    assert len(built) == REF_SIZE, f"size mismatch: {len(built)} != {REF_SIZE}"
    assert sha256(built) == REF_SHA256, f"sha256 mismatch: {sha256(built)}"
    assert built == ref, "byte-level mismatch against reference AUTOEXEC.BIN"
    assert (out_dir / "boot-bridge-manifest.json").is_file()
    assert (out_dir / "boot-bridge-relocations.json").is_file()
    print("[PASS] 1. Bit-exact CLI reconstruction (SHA-256:", REF_SHA256 + ")")


def test_no_camif_mode(tmp: Path) -> None:
    ref = REF_AUTOEXEC.read_bytes()
    rt_path = tmp / "ref_runtime.bin"
    out_dir = tmp / "out_nocamif"
    run_cli(
        HERE / "boot_bridge_psv1.py",
        [
            "--runtime",
            str(rt_path),
            "--entry",
            "0x003ad629",
            "--no-camif",
            "--out",
            str(out_dir),
        ],
    )
    built = (out_dir / "AUTOEXEC.BIN").read_bytes()
    assert len(built) == 0x2A00, f"unexpected --no-camif size: {len(built):#x}"
    assert built[:0x2988] == ref[:0x2988], "bridge+runtime mismatch in --no-camif mode"
    print("[PASS] 2. --no-camif mode matches reference [0x0..0x2988)")


def test_custom_resident_and_size(tmp: Path) -> None:
    ref = REF_AUTOEXEC.read_bytes()
    dummy_rt = bytes((i & 0xFF for i in range(16384)))
    rt_path = tmp / "dummy_16k.bin"
    rt_path.write_bytes(dummy_rt)
    out_dir = tmp / "out_custom"

    run_cli(
        HERE / "boot_bridge_psv1.py",
        [
            "--runtime",
            str(rt_path),
            "--entry",
            "0x003a0101",
            "--resident",
            "0x003a0000",
            "--bss-end",
            "0x003ae988",
            "--out",
            str(out_dir),
        ],
    )
    built = (out_dir / "AUTOEXEC.BIN").read_bytes()
    manifest = json.loads((out_dir / "boot-bridge-manifest.json").read_text())

    # Check literal patches for custom resident 0x003a0000
    assert struct.unpack_from("<I", built, 0x100 + 0x224)[0] == 0x003A0000 - bridge.HEAP_START
    assert struct.unpack_from("<I", built, 0x100 + 0x234)[0] == 0x003A0101
    # Check helper constants: copy_words = 0xE988 / 4 = 0x3A62
    assert struct.unpack_from("<I", built, 0x42C)[0] == 0x003A0000
    assert struct.unpack_from("<I", built, 0x430)[0] == 0x00003A62
    assert struct.unpack_from("<I", built, 0x438)[0] == 0x0000E988
    assert built[0x1000 : 0x1000 + len(dummy_rt)] == dummy_rt
    # CamifBin sections remain intact
    assert built[0x00829000:0x00844FA8] == ref[0x00829000:0x00844FA8]
    assert manifest["heap"]["new_length"] == hex(0x003A0000 - bridge.HEAP_START)
    print("[PASS] 3. Custom resident (0x003a0000, 16 KiB runtime) & CamifBin preservation")


def test_cstool_disassembly(tmp: Path) -> None:
    cstool = shutil.which("cstool")
    if not cstool:
        print("[SKIP] 4. cstool not found")
        return
    built = (tmp / "out_exact" / "AUTOEXEC.BIN").read_bytes()
    for label, start, end, va in [
        ("entry_stub", 0x000, 0x028, 0x00800000),
        ("reloc_head", 0x100, 0x204, 0x00800100),
        ("helper", 0x400, 0x428, 0x00800400),
        ("veneer_0", 0x600, 0x604, 0x00800600),
    ]:
        res = subprocess.run(
            [cstool, "thumb", built[start:end].hex(), hex(va)],
            capture_output=True,
            text=True,
            check=True,
        )
        assert len(res.stdout.strip().splitlines()) >= 1, f"empty disassembly for {label}"
    print("[PASS] 4. cstool Thumb-2 disassembly verified on stub, reloc, helper, veneer")


def test_safety_guards(tmp: Path) -> None:
    boot_good = bridge.DEFAULT_BOOTABLE.read_bytes()
    rt = b"\x00" * 64

    # 1. Wrong bootable signature
    bad_boot = bytearray(boot_good[:0x238])
    bad_boot[0x224:0x228] = b"\x00\x00\x00\x00"
    try:
        bridge.build(rt, 0x003AD001, bootable=bytes(bad_boot), include_camif=False)
        raise AssertionError("Expected ValueError for bad bootable signature")
    except ValueError:
        pass

    # 2. Resident too low (violates min_heap_len)
    try:
        bridge.build(rt, 0x002B0001, resident=0x002B0000, bootable=boot_good, include_camif=False)
        raise AssertionError("Expected ValueError for resident below min heap")
    except ValueError:
        pass

    # 3. Entry out of runtime range
    try:
        bridge.build(rt, 0x003AD101, resident=0x003AD000, bootable=boot_good, include_camif=False)
        raise AssertionError("Expected ValueError for entry outside runtime")
    except ValueError:
        pass

    # 4. Runtime exceeds HEAP_END - resident
    try:
        bridge.build(b"\x00" * 0x2000, 0x003AD001, resident=0x003AD000, bootable=boot_good, include_camif=False)
        raise AssertionError("Expected ValueError for oversized runtime")
    except ValueError:
        pass

    # 5. bss_end > HEAP_END
    try:
        bridge.build(rt, 0x003AD001, resident=0x003AD000, bss_end=0x003AF000, bootable=boot_good, include_camif=False)
        raise AssertionError("Expected ValueError for bss_end > HEAP_END")
    except ValueError:
        pass

    # 6. Overwrite refusal without --force
    out_dir = tmp / "out_exact"
    try:
        bridge.write_package(rt, 0x003AD001, out_dir, bootable=boot_good, include_camif=False, force=False)
        raise AssertionError("Expected FileExistsError when overwriting without force=True")
    except FileExistsError:
        pass

    print("[PASS] 5. All safety guards and overwrite protection verified")


def test_minimal_builder(tmp: Path) -> None:
    out_min_camif = tmp / "min_camif"
    run_cli(HERE / "minimal_build.py", ["--out", str(out_min_camif)])
    img_camif = (out_min_camif / "AUTOEXEC.BIN").read_bytes()
    assert img_camif[:8] == bytes.fromhex("dff800f0010010e0")
    assert len(img_camif) == REF_SIZE

    out_min_plain = tmp / "min_plain"
    run_cli(HERE / "minimal_build.py", ["--no-camif", "--out", str(out_min_plain)])
    img_plain = (out_min_plain / "AUTOEXEC.BIN").read_bytes()
    assert len(img_plain) == 512
    assert img_plain[:8] == bytes.fromhex("dff800f0010010e0")
    print("[PASS] 6. minimal_build.py verified (with CamifBin & --no-camif)")


def _sign_extend(val: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (val & (sign - 1)) - (val & sign)


class Thumb2Sim:
    """Minimal exact Thumb-2 simulator for ENTRY_COMPACT, HELPER_ROM_COPY, and HELPER_NO_CAMIF."""

    def __init__(self, mpidr: int = 0) -> None:
        self.regs = [0] * 16
        self.mpidr = mpidr
        self.z = False
        self.c = True
        self.it_cond: Optional[bool] = None
        self.mem: dict[int, bytearray] = {}
        self.cache_calls: list[tuple[int, int, int]] = []
        self.memcpy_calls: list[tuple[int, int, int, int]] = []
        self.memclr_calls: list[tuple[int, int, int]] = []

    def map_region(self, base: int, data: bytes) -> None:
        self.mem[base] = bytearray(data)

    def _locate(self, addr: int, size: int) -> tuple[bytearray, int]:
        for base, buf in self.mem.items():
            if base <= addr and addr + size <= base + len(buf):
                return buf, addr - base
        raise KeyError(f"Unmapped memory access at {addr:#010x} (size={size})")

    def read32(self, addr: int) -> int:
        buf, off = self._locate(addr, 4)
        return struct.unpack_from("<I", buf, off)[0]

    def read16(self, addr: int) -> int:
        buf, off = self._locate(addr, 2)
        return struct.unpack_from("<H", buf, off)[0]

    def write32(self, addr: int, val: int) -> None:
        buf, off = self._locate(addr, 4)
        struct.pack_into("<I", buf, off, val & 0xFFFFFFFF)

    def read_region(self, base: int, size: int) -> bytes:
        buf, off = self._locate(base, size)
        return bytes(buf[off : off + size])

    def write_bytes(self, base: int, data: bytes) -> None:
        buf, off = self._locate(base, len(data))
        buf[off : off + len(data)] = data

    def _handle_rom_call(self, target: int) -> bool:
        even = target & ~1
        if even == bridge.STOCK_MEMCPY_ALIGNED:
            assert target == bridge.STOCK_MEMCPY_ALIGNED, f"memcpy_aligned is ARM mode (must be even), got {target:#x}"
            dst, src, n = self.regs[0], self.regs[1], self.regs[2]
            if n:
                self.write_bytes(dst, self.read_region(src, n))
            self.regs[0] = (dst + n) & 0xFFFFFFFF
            self.memcpy_calls.append((target, dst, src, n))
            return True
        if even == bridge.STOCK_MEMCLR:
            dst, n = self.regs[0], self.regs[1]
            if n:
                self.write_bytes(dst, b"\x00" * n)
            self.memclr_calls.append((target | 1, dst, n))
            return True
        if even in (bridge.STOCK_DCACHE_CLEAN, bridge.STOCK_ICACHE_INV, bridge.STOCK_L2_CLEAN):
            self.cache_calls.append((target | 1, self.regs[0], self.regs[1]))
            return True
        return False

    def run(self, start_pc: int, stop_addrs: set[int], max_steps: int = 500000) -> int:
        self.regs[15] = start_pc & ~1
        for _ in range(max_steps):
            pc = self.regs[15]
            if pc in stop_addrs or (pc | 1) in stop_addrs:
                return pc
            if self._handle_rom_call(pc):
                self.regs[15] = self.regs[14] & ~1
                continue
            hw1 = self.read16(pc)
            is_32 = (hw1 & 0xE000) == 0xE000 and (hw1 & 0x1800) != 0x0000
            if not is_32:
                self._exec16(pc, hw1)
            else:
                hw2 = self.read16(pc + 2)
                self._exec32(pc, hw1, hw2)
        raise RuntimeError(f"Simulation exceeded {max_steps} steps at PC={self.regs[15]:#010x}")

    def _exec16(self, pc: int, hw: int) -> None:
        # nop (0xBF00)
        if hw == 0xBF00:
            self.regs[15] = pc + 2
            return
        # movs rd, #imm8 (00100 rd imm8)
        if (hw >> 11) == 0b00100:
            rd = (hw >> 8) & 7
            imm = hw & 0xFF
            self.regs[rd] = imm
            self.z = imm == 0
            self.regs[15] = pc + 2
            return
        # cmp rd, #imm8 (00101 rd imm8)
        if (hw >> 11) == 0b00101:
            rd = (hw >> 8) & 7
            imm = hw & 0xFF
            a = self.regs[rd]
            self.z = a == imm
            self.c = a >= imm
            self.regs[15] = pc + 2
            return
        # it eq (0xBF08)
        if hw == 0xBF08:
            self.it_cond = self.z
            self.regs[15] = pc + 2
            return
        # adds rd, rn, rm (0001100 rm rn rd)
        if (hw >> 9) == 0b0001100:
            rm = (hw >> 6) & 7
            rn = (hw >> 3) & 7
            rd = hw & 7
            res = self.regs[rn] + self.regs[rm]
            self.c = res > 0xFFFFFFFF
            res &= 0xFFFFFFFF
            self.regs[rd] = res
            self.z = res == 0
            self.regs[15] = pc + 2
            return
        # subs rd, #imm8 (00111 rd imm8)
        if (hw >> 11) == 0b00111:
            rd = (hw >> 8) & 7
            imm = hw & 0xFF
            a = self.regs[rd]
            res = (a - imm) & 0xFFFFFFFF
            self.regs[rd] = res
            self.z = res == 0
            self.c = a >= imm
            self.regs[15] = pc + 2
            return
        # adds rd, #imm8 (00110 rd imm8)
        if (hw >> 11) == 0b00110:
            rd = (hw >> 8) & 7
            imm = hw & 0xFF
            a = self.regs[rd]
            res = a + imm
            self.c = res > 0xFFFFFFFF
            res &= 0xFFFFFFFF
            self.regs[rd] = res
            self.z = res == 0
            self.regs[15] = pc + 2
            return
        # eors rd, rm (010000 0001 rm rd)
        if (hw >> 6) == 0b0100000001:
            rm = (hw >> 3) & 7
            rd = hw & 7
            res = (self.regs[rd] ^ self.regs[rm]) & 0xFFFFFFFF
            self.regs[rd] = res
            self.z = res == 0
            self.regs[15] = pc + 2
            return
        # cmp rn, rm (010000 1010 rm rn)
        if (hw >> 6) == 0b0100001010:
            rm = (hw >> 3) & 7
            rn = hw & 7
            a, b = self.regs[rn], self.regs[rm]
            self.z = a == b
            self.c = a >= b
            self.regs[15] = pc + 2
            return
        # mov rd, rm (010001 10 D rm rd)
        if (hw >> 8) == 0b01000110:
            rd = ((hw >> 4) & 8) | (hw & 7)
            rm = (hw >> 3) & 0xF
            self.regs[rd] = self.regs[rm]
            self.regs[15] = pc + 2
            return
        # bx rm (010001 110 rm 000)
        if (hw >> 7) == 0b010001110:
            rm = (hw >> 3) & 0xF
            self.regs[15] = self.regs[rm] & ~1
            return
        # blx rm (010001 111 rm 000)
        if (hw >> 7) == 0b010001111:
            rm = (hw >> 3) & 0xF
            target = self.regs[rm]
            if not self._handle_rom_call(target):
                raise NotImplementedError(f"Unsupported BLX target {target:#010x} at {pc:#010x}")
            self.regs[15] = pc + 2
            return
        # ldr rt, [pc, #imm8*4] (01001 rt imm8)
        if (hw >> 11) == 0b01001:
            rt = (hw >> 8) & 7
            addr = ((pc + 4) & ~3) + ((hw & 0xFF) << 2)
            self.regs[rt] = self.read32(addr)
            self.regs[15] = pc + 2
            return
        # ldr rt, [rn, #0] (01101 00000 rn rt)
        if (hw >> 6) == 0b0110100000:
            rn = (hw >> 3) & 7
            rt = hw & 7
            self.regs[rt] = self.read32(self.regs[rn])
            self.regs[15] = pc + 2
            return
        # adr rd, [pc, #imm8*4] (10100 rd imm8)
        if (hw >> 11) == 0b10100:
            rd = (hw >> 8) & 7
            self.regs[rd] = ((pc + 4) & ~3) + ((hw & 0xFF) << 2)
            self.regs[15] = pc + 2
            return
        # cbz rn, imm (1011 00 i 1 imm5 rn)
        if (hw & 0xFD00) == 0xB100:
            rn = hw & 7
            i = (hw >> 9) & 1
            imm5 = (hw >> 3) & 0x1F
            off = (i << 6) | (imm5 << 1)
            if self.regs[rn] == 0:
                self.regs[15] = pc + 4 + off
            else:
                self.regs[15] = pc + 2
            return
        # ldm rn!, {reglist} (11001 rn reglist)
        if (hw >> 11) == 0b11001:
            rn = (hw >> 8) & 7
            mask = hw & 0xFF
            addr = self.regs[rn]
            for r in range(8):
                if mask & (1 << r):
                    self.regs[r] = self.read32(addr)
                    addr += 4
            if not (mask & (1 << rn)):
                self.regs[rn] = addr
            self.regs[15] = pc + 2
            return
        # b<cond> (1101 cond imm8)
        if (hw >> 12) == 0b1101 and ((hw >> 8) & 0xF) < 0xE:
            cond = (hw >> 8) & 0xF
            off = _sign_extend(hw & 0xFF, 8) << 1
            taken = {
                0x0: self.z,       # eq
                0x1: not self.z,   # ne
                0x3: not self.c,   # lo / cc
            }[cond]
            self.regs[15] = (pc + 4 + off) if taken else (pc + 2)
            return
        # b imm11 (11100 imm11)
        if (hw >> 11) == 0b11100:
            off = _sign_extend(hw & 0x7FF, 11) << 1
            self.regs[15] = pc + 4 + off
            return
        raise NotImplementedError(f"Unsupported Thumb-16 opcode {hw:#06x} at {pc:#010x}")

    def _exec32(self, pc: int, hw1: int, hw2: int) -> None:
        # mrc p15, #0, r0, c0, c0, #5 -> 0xEE10 0FB0 (in LE halfwords: hw1=0xEE10, hw2=0x0FB0)
        if hw1 == 0xEE10 and hw2 == 0x0FB0:
            self.regs[0] = self.mpidr
            self.regs[15] = pc + 4
            return
        # tst.w rn, #imm (F01n 0Fimm8)
        if (hw1 & 0xFFF0) == 0xF010 and (hw2 & 0x8F00) == 0x0F00:
            rn = hw1 & 0xF
            imm = hw2 & 0xFF
            self.z = (self.regs[rn] & imm) == 0
            self.regs[15] = pc + 4
            return
        # ldr rt, [rn], #imm8 (F85n tBimm8)
        if (hw1 & 0xFFF0) == 0xF850 and (hw2 & 0x0F00) == 0x0B00:
            rn = hw1 & 0xF
            rt = (hw2 >> 12) & 0xF
            imm = hw2 & 0xFF
            self.regs[rt] = self.read32(self.regs[rn])
            self.regs[rn] = (self.regs[rn] + imm) & 0xFFFFFFFF
            self.regs[15] = pc + 4
            return
        # str rt, [rn], #imm8 (F84n tBimm8)
        if (hw1 & 0xFFF0) == 0xF840 and (hw2 & 0x0F00) == 0x0B00:
            rn = hw1 & 0xF
            rt = (hw2 >> 12) & 0xF
            imm = hw2 & 0xFF
            self.write32(self.regs[rn], self.regs[rt])
            self.regs[rn] = (self.regs[rn] + imm) & 0xFFFFFFFF
            self.regs[15] = pc + 4
            return
        # ror.w rd, rm, #imm5 (EA4F 0 rd imm3 11 imm2 rm) -> 4fea 7131 (ror.w r1, r1, #13)
        if hw1 == 0xEA4F and (hw2 & 0x8030) == 0x0030:
            # imm3=(hw2>>12)&7, imm2=(hw2>>6)&3 -> shift = (imm3<<2)|imm2
            shift = (((hw2 >> 12) & 7) << 2) | ((hw2 >> 6) & 3)
            rd = (hw2 >> 8) & 0xF
            rm = hw2 & 0xF
            v = self.regs[rm]
            res = ((v >> shift) | ((v << (32 - shift)) & 0xFFFFFFFF)) & 0xFFFFFFFF
            self.regs[rd] = res
            self.regs[15] = pc + 4
            return
        # ldm.w rn!, {reglist} (E8B0..E8BF)
        if (hw1 & 0xFFF0) == 0xE8B0:
            rn = hw1 & 0xF
            addr = self.regs[rn]
            for r in range(16):
                if hw2 & (1 << r):
                    self.regs[r] = self.read32(addr)
                    addr += 4
            self.regs[rn] = addr
            self.regs[15] = pc + 4
            return
        # stm.w rn!, {reglist} (E8A0..E8AF)
        if (hw1 & 0xFFF0) == 0xE8A0:
            rn = hw1 & 0xF
            addr = self.regs[rn]
            for r in range(16):
                if hw2 & (1 << r):
                    self.write32(addr, self.regs[r])
                    addr += 4
            self.regs[rn] = addr
            self.regs[15] = pc + 4
            return
        # ldr.w pc, [pc, #imm12] (F8DF Fimm12)
        if hw1 == 0xF8DF and (hw2 >> 12) == 0xF:
            imm12 = hw2 & 0xFFF
            addr = ((pc + 4) & ~3) + imm12
            self.regs[15] = self.read32(addr)
            return
        # add.w r1, r1, #0x01000000 (0xF101 0x7180)
        if hw1 == 0xF101 and hw2 == 0x7180:
            cond_ok = True if self.it_cond is None else self.it_cond
            self.it_cond = None
            if cond_ok:
                self.regs[1] = (self.regs[1] + 0x01000000) & 0xFFFFFFFF
            self.regs[15] = pc + 4
            return
        # bl imm (F000 D000)
        tgt = bridge.decode_thumb_bl(hw1, hw2, pc)
        if tgt is not None:
            self.regs[14] = (pc + 4) | 1
            self.regs[15] = tgt
            return
        # b.w imm (F000 9000)
        if (hw1 & 0xF800) == 0xF000 and (hw2 & 0xD000) == 0x9000:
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
            self.regs[15] = (pc + 4 + imm25) & 0xFFFFFFFF
            return
        raise NotImplementedError(f"Unsupported Thumb-32 opcode {hw1:#06x} {hw2:#06x} at {pc:#010x}")


def test_compact_rom_copy_and_emulation(tmp: Path) -> None:
    ref = REF_AUTOEXEC.read_bytes()
    boot_full = bridge.DEFAULT_BOOTABLE.read_bytes()
    camif_full = bridge.DEFAULT_CAMIF.read_bytes()
    rt_path = tmp / "ref_runtime.bin"
    out_dir = tmp / "out_compact_rom"

    run_cli(
        HERE / "boot_bridge_psv1.py",
        [
            "--compact",
            "--camif-mode",
            "rom-copy",
            "--runtime",
            str(rt_path),
            "--entry",
            "0x003ad629",
            "--resident",
            "0x003ad000",
            "--bss-end",
            "0x003ae988",
            "--out",
            str(out_dir),
        ],
    )
    img = (out_dir / "AUTOEXEC.BIN").read_bytes()
    manifest = json.loads((out_dir / "boot-bridge-manifest.json").read_text())
    assert len(img) == 3584, f"expected 3584 bytes, got {len(img)}"
    assert manifest["layout_mode"] == "compact"
    assert manifest["camif_mode"] == "rom-copy"
    assert manifest["resident"]["rt_stored_bytes"] == 0x964
    assert manifest["resident"]["bss_zeroed_bytes"] == 0x1024

    cstool = shutil.which("cstool")
    if cstool:
        reloc_off = int(manifest["bridge"]["relocated_boot_offset"], 16)
        helper_off = int(manifest["bridge"]["helper_offset"], 16)
        for start, end, va in [
            (0x000, 0x028, 0x00800000),
            (reloc_off, reloc_off + 0x104, 0x00800000 + reloc_off),
            (helper_off, helper_off + 0x54, 0x00800000 + helper_off),
        ]:
            subprocess.run([cstool, "thumb", img[start:end].hex(), hex(va)], capture_output=True, check=True)

    # Case A: Core 0 + matching ROM -> jumps to 0x00800038 (reloc_off)
    reloc_entry = 0x00800000 + int(manifest["bridge"]["relocated_boot_offset"], 16)
    sim_a = Thumb2Sim(mpidr=0)
    sim_a.map_region(0x00800000, img)
    sim_a.map_region(0xE0100000, boot_full[:0x238])
    pc_a = sim_a.run(0x00800000, {reloc_entry, 0xE0100001})
    assert pc_a == reloc_entry, f"expected {reloc_entry:#x}, got {pc_a:#x}"

    # Case B: Core 1 -> fallback 0xE0100001
    sim_b = Thumb2Sim(mpidr=1)
    sim_b.map_region(0x00800000, img)
    sim_b.map_region(0xE0100000, boot_full[:0x238])
    pc_b = sim_b.run(0x00800000, {reloc_entry, 0xE0100001})
    assert pc_b == 0xE0100001, f"expected fallback 0xE0100001, got {pc_b:#x}"

    # Case C: Core 0 + 1-bit flipped ROM -> fallback 0xE0100001
    bad_rom = bytearray(boot_full[:0x238])
    bad_rom[0x100] ^= 0x01
    sim_c = Thumb2Sim(mpidr=0)
    sim_c.map_region(0x00800000, img)
    sim_c.map_region(0xE0100000, bytes(bad_rom))
    pc_c = sim_c.run(0x00800000, {reloc_entry, 0xE0100001})
    assert pc_c == 0xE0100001, f"expected fallback on ROM mismatch, got {pc_c:#x}"

    # Case D: Full execution of HELPER_ROM_COPY
    helper_va = 0x00800000 + int(manifest["bridge"]["helper_offset"], 16)
    cont_va = 0x00800000 + int(manifest["bridge"]["relocated_boot_offset"], 16) + 0x154
    sim_d = Thumb2Sim(mpidr=0)
    sim_d.map_region(0x00800000, img)
    sim_d.map_region(0xE3E40000, camif_full)
    sim_d.map_region(0x003AD000, b"\xAA" * 0x1988)
    sim_d.map_region(0x01029000, b"\x55" * 0x1BFA8)
    sim_d.map_region(0x02780000, b"\x55" * 0x17A08)
    sim_d.map_region(0x010E7000, b"\x55" * 0x22658)
    pc_d = sim_d.run(helper_va, {cont_va})
    assert pc_d == cont_va, f"expected {cont_va:#x}, got {pc_d:#x}"

    assert sim_d.read_region(0x003AD000, 0x1988) == ref[0x1000:0x2988]
    assert sim_d.read_region(0x01029000, 0x1BFA8) == ref[0x00829000:0x00844FA8]
    assert sim_d.read_region(0x02780000, 0x17A08) == ref[0x01F80000:0x01F97A08]
    assert sim_d.read_region(0x010E7000, 0x22658) == ref[0x008E7000:0x00909658]
    assert len(sim_d.memcpy_calls) == 4
    assert sim_d.memclr_calls == [(0xE072DFF1, 0x003AD964, 0x1024)]
    assert sim_d.cache_calls == [
        (0xE072B0C5, 0x003AD000, 0x1988),
        (0xE072B199, 0x003AD000, 0x1988),
        (0xE072B0C5, 0x01029000, 0x1BFA8),
        (0xE011E6FD, 0x01029000, 0x1BFA8),
        (0xE072B0C5, 0x02780000, 0x17A08),
        (0xE011E6FD, 0x02780000, 0x17A08),
        (0xE072B0C5, 0x010E7000, 0x22658),
        (0xE011E6FD, 0x010E7000, 0x22658),
    ], f"unexpected cache calls: {sim_d.cache_calls}"

    # Case E: Missing CMIF magic at 0xE3E40000 -> skips CamifBin copy safely
    sim_e = Thumb2Sim(mpidr=0)
    sim_e.map_region(0x00800000, img)
    sim_e.map_region(0xE3E40000, b"\x00" * 16)
    sim_e.map_region(0x003AD000, b"\xAA" * 0x1988)
    pc_e = sim_e.run(helper_va, {cont_va})
    assert pc_e == cont_va
    assert sim_e.read_region(0x003AD000, 0x1988) == ref[0x1000:0x2988]
    assert len(sim_e.cache_calls) == 2

    print("[PASS] 7. Compact rom-copy build (3,584 B) & full Thumb-2 execution simulation")


def test_compact_no_camif_and_emulation(tmp: Path) -> None:
    ref = REF_AUTOEXEC.read_bytes()
    rt_path = tmp / "ref_runtime.bin"
    out_dir = tmp / "out_compact_none"
    run_cli(
        HERE / "boot_bridge_psv1.py",
        [
            "--compact",
            "--no-camif",
            "--runtime",
            str(rt_path),
            "--entry",
            "0x003ad629",
            "--out",
            str(out_dir),
        ],
    )
    img = (out_dir / "AUTOEXEC.BIN").read_bytes()
    manifest = json.loads((out_dir / "boot-bridge-manifest.json").read_text())
    assert len(img) == 3584
    assert manifest["camif_mode"] == "none"

    helper_va = 0x00800000 + int(manifest["bridge"]["helper_offset"], 16)
    cont_va = 0x00800000 + int(manifest["bridge"]["relocated_boot_offset"], 16) + 0x154
    sim = Thumb2Sim(mpidr=0)
    sim.map_region(0x00800000, img)
    sim.map_region(0x003AD000, b"\xAA" * 0x1988)
    pc = sim.run(helper_va, {cont_va})
    assert pc == cont_va
    assert sim.read_region(0x003AD000, 0x1988) == ref[0x1000:0x2988]
    assert sim.cache_calls == [
        (0xE072B0C5, 0x003AD000, 0x1988),
        (0xE072B199, 0x003AD000, 0x1988),
    ]
    print("[PASS] 8. Compact --no-camif build (3,584 B) & Thumb-2 execution simulation")


def test_extended_overlay_flash_build_and_sim(tmp: Path) -> None:
    ref = REF_AUTOEXEC.read_bytes()
    boot_full = bridge.DEFAULT_BOOTABLE.read_bytes()
    camif_full = bridge.DEFAULT_CAMIF.read_bytes()
    out_dir = tmp / "out_overlay_flash"

    run_cli(
        HERE / "build_patch_runtime.py",
        [
            "--rec-level-grid",
            "--rec-histogram",
            "--out",
            str(out_dir),
        ],
    )
    img = (out_dir / "AUTOEXEC.BIN").read_bytes()
    manifest = json.loads((out_dir / "boot-bridge-manifest.json").read_text())
    patch_manifest = json.loads((out_dir / "patch-manifest.json").read_text())

    assert len(img) == 3584, f"expected 3584 bytes, got {len(img)}"
    assert patch_manifest["num_patches"] == 24
    assert patch_manifest["num_4k_pages"] == 12
    assert patch_manifest["num_1mb_sections"] == 4

    cstool = shutil.which("cstool")
    if cstool:
        for addr_s, hex_s, expected_tokens in [
            ("0xe04d0866", "04e000bf", ("#0xe04d0872", "nop")),
            ("0xe04fcab0", "02e000bf", ("#0xe04fcab8", "nop")),
            ("0xe04fd358", "012010bd", ("movs\tr0, #1", "pop\t{r4, pc}")),
            ("0xe069be40", "02e000bf", ("#0xe069be48", "nop")),
            ("0xe06d3bb6", "18e000bf", ("#0xe06d3bea", "nop")),
        ]:
            dis = subprocess.run(
                [cstool, "thumb", hex_s, addr_s],
                capture_output=True,
                text=True,
                check=True,
            ).stdout
            for tok in expected_tokens:
                assert tok in dis, f"missing {tok!r} in {dis!r}"

    # Simulate ENTRY_COMPACT (core 0 -> 0x00800038, core 1 -> 0xE0100001, flipped -> 0xE0100001)
    reloc_entry = 0x00800000 + int(manifest["bridge"]["relocated_boot_offset"], 16)
    for mpidr, flip, expected_pc in [
        (0, False, reloc_entry),
        (1, False, 0xE0100001),
        (0, True, 0xE0100001),
    ]:
        rom_bytes = bytearray(boot_full[:0x238])
        if flip:
            rom_bytes[0x10] ^= 0x80
        sim_e = Thumb2Sim(mpidr=mpidr)
        sim_e.map_region(0x00800000, img)
        sim_e.map_region(0xE0100000, bytes(rom_bytes))
        assert sim_e.run(0x00800000, {reloc_entry, 0xE0100001}) == expected_pc

    # Simulate HELPER_ROM_COPY
    helper_va = 0x00800000 + int(manifest["bridge"]["helper_offset"], 16)
    cont_va = 0x00800000 + int(manifest["bridge"]["relocated_boot_offset"], 16) + 0x154
    sim = Thumb2Sim(mpidr=0)
    sim.map_region(0x00800000, img)
    sim.map_region(0xE3E40000, camif_full)
    sim.map_region(0x003AD000, b"\xAA" * 0x1988)
    sim.map_region(0x01029000, b"\x55" * 0x1BFA8)
    sim.map_region(0x02780000, b"\x55" * 0x17A08)
    sim.map_region(0x010E7000, b"\x55" * 0x22658)
    assert sim.run(helper_va, {cont_va}) == cont_va

    # Verify CamifBin segments restored
    assert sim.read_region(0x01029000, 0x1BFA8) == ref[0x00829000:0x00844FA8]
    assert sim.read_region(0x02780000, 0x17A08) == ref[0x01F80000:0x01F97A08]
    assert sim.read_region(0x010E7000, 0x22658) == ref[0x008E7000:0x00909658]

    # Read back live runtime in RAM [0x003AD000..0x003AE988) and audit all in-RAM pointers & tables
    ram_rt = sim.read_region(0x003AD000, 0x1988)
    patches_ptr = struct.unpack_from("<I", ram_rt, 0x238)[0]
    num_patches_ptr = struct.unpack_from("<I", ram_rt, 0x234)[0]
    num_pages_ptr = struct.unpack_from("<I", ram_rt, 0x210)[0]
    num_secs_ptr = struct.unpack_from("<I", ram_rt, 0x214)[0]
    pages_ptr = struct.unpack_from("<I", ram_rt, 0x228)[0]
    secs_ptr = struct.unpack_from("<I", ram_rt, 0x22C)[0]
    sync_state_ptr = struct.unpack_from("<I", ram_rt, 0x4AC)[0]
    l1_mirror_ptr = struct.unpack_from("<I", ram_rt, 0x224)[0]

    assert struct.unpack_from("<I", ram_rt, num_patches_ptr - 0x003AD000)[0] == 24
    assert struct.unpack_from("<I", ram_rt, num_pages_ptr - 0x003AD000)[0] == 12
    assert struct.unpack_from("<I", ram_rt, num_secs_ptr - 0x003AD000)[0] == 4

    # Verify all 24 patches in RAM (19 flash + 5 optimal zero-overhead overlay)
    expected_overlay = {
        0xE04D0866: (bytes.fromhex("dcf10bfa"), bytes.fromhex("04e000bf")),
        0xE04FCAB0: (bytes.fromhex("b0f1f9f8"), bytes.fromhex("02e000bf")),
        0xE04FD358: (bytes.fromhex("aff1a5fc"), bytes.fromhex("012010bd")),
        0xE069BE40: (bytes.fromhex("10f031ff"), bytes.fromhex("02e000bf")),
        0xE06D3BB6: (bytes.fromhex("28f2f4fd"), bytes.fromhex("18e000bf")),
    }
    found_addrs = set()
    for i in range(24):
        addr, old_va, new_va = struct.unpack_from("<III", ram_rt, patches_ptr - 0x003AD000 + i * 12)
        found_addrs.add(addr)
        old_b = ram_rt[old_va - 0x003AD000 : old_va - 0x003AD000 + 4]
        new_b = ram_rt[new_va - 0x003AD000 : new_va - 0x003AD000 + 4]
        if addr >= 0xE0100000:
            assert boot_full[addr - 0xE0100000 : addr - 0xE0100000 + 4] == old_b
        if addr in expected_overlay:
            exp_old, exp_new = expected_overlay[addr]
            assert old_b == exp_old, f"{addr:#x}: old {old_b.hex()} != {exp_old.hex()}"
            assert new_b == exp_new, f"{addr:#x}: new {new_b.hex()} != {exp_new.hex()}"
    assert set(expected_overlay).issubset(found_addrs)
    assert 0xE04D086C not in found_addrs, "redundant 0xE04D086C should be fused into 0xE04D0866"

    # Verify pages & sections
    pages = [struct.unpack_from("<I", ram_rt, pages_ptr - 0x003AD000 + i * 8)[0] for i in range(12)]
    secs = [struct.unpack_from("<I", ram_rt, secs_ptr - 0x003AD000 + i * 8)[0] for i in range(4)]
    assert secs == [0xE0400000, 0xE0600000, 0xE0700000, 0xE0800000]
    assert {0xE04D0000, 0xE04FC000, 0xE04FD000, 0xE069B000, 0xE06D3000}.issubset(set(pages))

    # Verify BSS sync_state (8 B) & l1_mirror (64 B) are zeroed
    assert ram_rt[sync_state_ptr - 0x003AD000 : sync_state_ptr - 0x003AD000 + 8] == b"\x00" * 8
    assert ram_rt[l1_mirror_ptr - 0x003AD000 : l1_mirror_ptr - 0x003AD000 + 64] == b"\x00" * 64
    print("[PASS] 9. Extended overlay+flash build (24 patches: 19 flash + 5 optimal overlay, 3,584 B) & live RAM audit")


def test_still_zebra_extended_l1_build_and_sim(tmp: Path) -> None:
    boot_full = bridge.DEFAULT_BOOTABLE.read_bytes()
    camif_full = bridge.DEFAULT_CAMIF.read_bytes()
    out_dir = tmp / "out_rec_overlay_flash_zebra"

    run_cli(
        HERE / "build_patch_runtime.py",
        [
            "--rec-level-grid",
            "--rec-histogram",
            "--still-zebra",
            "--out",
            str(out_dir),
        ],
    )
    img = (out_dir / "AUTOEXEC.BIN").read_bytes()
    manifest = json.loads((out_dir / "boot-bridge-manifest.json").read_text())
    patch_manifest = json.loads((out_dir / "patch-manifest.json").read_text())

    assert len(img) == 3584, f"expected 3584 bytes, got {len(img)}"
    assert patch_manifest["rom_l1_range"] == "0xE0000000..0xE1FFFFFF"
    assert patch_manifest["l1_mirror_entries"] == 32
    assert patch_manifest["num_patches"] == 46
    assert patch_manifest["num_4k_pages"] == 16
    assert patch_manifest["num_1mb_sections"] == 6
    assert patch_manifest["flash_ram_sync_enabled"] is True
    assert int(patch_manifest["bss_end_used"], 16) <= int(patch_manifest["bss_clean_end"], 16) <= 0x003AE988

    prod_bin = WORKSPACE / "psv1_rec_overlay_flash" / "AUTOEXEC.BIN"
    if prod_bin.exists():
        assert img == prod_bin.read_bytes(), "psv1_rec_overlay_flash/AUTOEXEC.BIN is out of sync with builder"

    cstool = shutil.which("cstool")
    if cstool:
        dis_g1 = subprocess.run(
            [cstool, "thumb", "bbf1000f01d1", "0xe07b6044"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        assert "cmp.w\tfp, #0" in dis_g1 and "bne\t#0xe07b604e" in dis_g1, dis_g1

    # Simulate HELPER_ROM_COPY and audit live RAM [0x003AD000..0x003AE988)
    helper_va = 0x00800000 + int(manifest["bridge"]["helper_offset"], 16)
    cont_va = 0x00800000 + int(manifest["bridge"]["relocated_boot_offset"], 16) + 0x154
    sim = Thumb2Sim(mpidr=0)
    sim.map_region(0x00800000, img)
    sim.map_region(0xE3E40000, camif_full)
    sim.map_region(0x003AD000, b"\xAA" * 0x1988)
    sim.map_region(0x01029000, b"\x55" * 0x1BFA8)
    sim.map_region(0x02780000, b"\x55" * 0x17A08)
    sim.map_region(0x010E7000, b"\x55" * 0x22658)
    assert sim.run(helper_va, {cont_va}) == cont_va

    ram_rt = sim.read_region(0x003AD000, 0x1988)
    patches_ptr = struct.unpack_from("<I", ram_rt, 0x238)[0]
    num_patches_ptr = struct.unpack_from("<I", ram_rt, 0x234)[0]
    num_pages_ptr = struct.unpack_from("<I", ram_rt, 0x210)[0]
    num_secs_ptr = struct.unpack_from("<I", ram_rt, 0x214)[0]
    pages_ptr = struct.unpack_from("<I", ram_rt, 0x228)[0]
    secs_ptr = struct.unpack_from("<I", ram_rt, 0x22C)[0]
    sync_state_ptr = struct.unpack_from("<I", ram_rt, 0x4AC)[0]
    l1_mirror_ptr = struct.unpack_from("<I", ram_rt, 0x224)[0]

    assert struct.unpack_from("<I", ram_rt, num_patches_ptr - 0x003AD000)[0] == 46
    assert struct.unpack_from("<I", ram_rt, num_pages_ptr - 0x003AD000)[0] == 16
    assert struct.unpack_from("<I", ram_rt, num_secs_ptr - 0x003AD000)[0] == 6

    expected_zebra = {
        0xE07B6046: (bytes.fromhex("020f01d0"), bytes.fromhex("000f01d1")),
        0xE1BB0F70: (bytes.fromhex("00010000"), bytes.fromhex("0f010000")),
        0xE190B028: (bytes.fromhex("38d18fe1"), bytes.fromhex("18d18fe1")),
        0xE190B09C: (bytes.fromhex("38d18fe1"), bytes.fromhex("14d18fe1")),
        0xE1916254: (bytes.fromhex("0cd18fe1"), bytes.fromhex("20d18fe1")),
        0xE19162C8: (bytes.fromhex("0cd18fe1"), bytes.fromhex("20d18fe1")),
    }
    found_addrs = set()
    for i in range(46):
        addr, old_va, new_va = struct.unpack_from("<III", ram_rt, patches_ptr - 0x003AD000 + i * 12)
        found_addrs.add(addr)
        old_b = ram_rt[old_va - 0x003AD000 : old_va - 0x003AD000 + 4]
        new_b = ram_rt[new_va - 0x003AD000 : new_va - 0x003AD000 + 4]
        if addr >= 0xE0100000:
            assert boot_full[addr - 0xE0100000 : addr - 0xE0100000 + 4] == old_b
        if addr in expected_zebra:
            exp_old, exp_new = expected_zebra[addr]
            assert old_b == exp_old, f"{addr:#x}: old {old_b.hex()} != {exp_old.hex()}"
            assert new_b == exp_new, f"{addr:#x}: new {new_b.hex()} != {exp_new.hex()}"
    assert set(expected_zebra).issubset(found_addrs)

    pages = [struct.unpack_from("<I", ram_rt, pages_ptr - 0x003AD000 + i * 8)[0] for i in range(16)]
    secs = [struct.unpack_from("<I", ram_rt, secs_ptr - 0x003AD000 + i * 8)[0] for i in range(6)]
    assert secs == [0xE0400000, 0xE0600000, 0xE0700000, 0xE0800000, 0xE1900000, 0xE1B00000]
    assert {0xE07B6000, 0xE190B000, 0xE1916000, 0xE1BB0000}.issubset(set(pages))

    assert ram_rt[sync_state_ptr - 0x003AD000 : sync_state_ptr - 0x003AD000 + 8] == b"\x00" * 8
    assert ram_rt[l1_mirror_ptr - 0x003AD000 : l1_mirror_ptr - 0x003AD000 + 128] == b"\x00" * 128

    # Verify V1Flash 32-entry L1 supersection verifier loop (0x003AD248..0x003AD260) on mocked TTBR1
    # Verify V1Flash 32-entry L1 supersection verifier loop (0x003AD248..0x003AD260),
    # tightened runtime+BSS flush movw (0x003AD1FC..0x003AD200), and 4x word-copy (0x003AD2B0..0x003AD2C0)
    if cstool:
        dis_l1 = subprocess.run(
            [cstool, "thumb", ram_rt[0x248:0x260].hex(), "0x003ad248"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        assert "movs\tr2, #0x20" in dis_l1 and "addeq.w\tr1, r1, #0x1000000" in dis_l1, dis_l1

        dis_flush = subprocess.run(
            [cstool, "thumb", ram_rt[0x1FC:0x200].hex(), "0x003ad1fc"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        assert "movw\tr1, #0xb60" in dis_flush, dis_flush

        dis_wc = subprocess.run(
            [cstool, "thumb", ram_rt[0x2B0:0x2C0].hex(), "0x003ad2b0"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        assert "ldr\tr3, [r1], #4" in dis_wc and "str\tr3, [r0], #4" in dis_wc, dis_wc

    # Verify flash XSync RAM write at 0x003AD32A..0x003AD336 is still active
    assert ram_rt[0x32A:0x336] == bytes.fromhex("0a48902101704ff404514180")

    # Simulate 0x003AD2B0 word-copy on both 4 KB aligned page copy and 2-byte aligned 4-byte patch write
    sim_wc = Thumb2Sim(mpidr=0)
    sim_wc.map_region(0x003AD000, ram_rt)
    src_4k = bytes((i * 17 + 3) & 0xFF for i in range(0x1000))
    sim_wc.map_region(0x04000000, src_4k)
    sim_wc.map_region(0x04010000, b"\x00" * 0x1000)
    sim_wc.regs[0] = 0x04010000
    sim_wc.regs[1] = 0x04000000
    sim_wc.regs[2] = 0x1000
    sim_wc.regs[14] = 0x040FFFFE
    assert sim_wc.run(0x003AD2B0, {0x040FFFFE}) == 0x040FFFFE
    assert sim_wc.read_region(0x04010000, 0x1000) == src_4k

    sim_wc.map_region(0x04020000, b"\xAA\xAA\x11\x22\x33\x44\xBB\xBB")
    sim_wc.map_region(0x04030000, b"\xCC\xCC\x00\x00\x00\x00\xDD\xDD")
    sim_wc.regs[0] = 0x04030002
    sim_wc.regs[1] = 0x04020002
    sim_wc.regs[2] = 4
    sim_wc.regs[14] = 0x040FFFFE
    assert sim_wc.run(0x003AD2B0, {0x040FFFFE}) == 0x040FFFFE
    assert sim_wc.read_region(0x04030000, 8) == b"\xCC\xCC\x11\x22\x33\x44\xDD\xDD"

    for bad_idx in (None, 5, 25):
        ttbr1 = bytearray()
        for idx in range(32):
            val = 0xE005D406 if idx < 16 else 0xE105D406
            if idx == bad_idx:
                val ^= 0x100
            ttbr1.extend(struct.pack("<I", val))
        sim_v = Thumb2Sim(mpidr=0)
        sim_v.map_region(0x003AD000, ram_rt)
        sim_v.map_region(0xDFFC3800, bytes(ttbr1))
        stop_pc = sim_v.run(0x003AD248, {0x003AD260, 0x003AD292})
        if bad_idx is None:
            assert stop_pc == 0x003AD260, f"expected pass at 0x3ad260, got {stop_pc:#x}"
        else:
            assert stop_pc == 0x003AD292, f"expected fail at 0x3ad292 for idx={bad_idx}, got {stop_pc:#x}"
            assert sim_v.regs[2] < sim_v.regs[1], "fail path should produce r2 < r1 so cmp r2, r1 returns 0"

    print("[PASS] 10. Still Zebra + 32 MB V1Flash L1 build (46 patches, 3,584 B) & 32-entry TTBR1 sim")


def test_no_flash_purity(tmp: Path) -> None:
    camif_full = bridge.DEFAULT_CAMIF.read_bytes()
    out_dir = tmp / "out_no_flash"
    run_cli(
        HERE / "build_patch_runtime.py",
        [
            "--no-flash",
            "--rec-level-grid",
            "--rec-histogram",
            "--out",
            str(out_dir),
        ],
    )
    img = (out_dir / "AUTOEXEC.BIN").read_bytes()
    manifest = json.loads((out_dir / "boot-bridge-manifest.json").read_text())
    patch_manifest = json.loads((out_dir / "patch-manifest.json").read_text())
    assert patch_manifest["num_patches"] == 5
    assert patch_manifest["flash_ram_sync_enabled"] is False

    helper_va = 0x00800000 + int(manifest["bridge"]["helper_offset"], 16)
    cont_va = 0x00800000 + int(manifest["bridge"]["relocated_boot_offset"], 16) + 0x154
    sim = Thumb2Sim(mpidr=0)
    sim.map_region(0x00800000, img)
    sim.map_region(0xE3E40000, camif_full)
    sim.map_region(0x003AD000, b"\xAA" * 0x1988)
    sim.map_region(0x01029000, b"\x55" * 0x1BFA8)
    sim.map_region(0x02780000, b"\x55" * 0x17A08)
    sim.map_region(0x010E7000, b"\x55" * 0x22658)
    assert sim.run(helper_va, {cont_va}) == cont_va
    ram_rt = sim.read_region(0x003AD000, 0x1988)
    assert ram_rt[0x32A:0x336] == bytes.fromhex("00bf" * 6), "expected 6x nop in --no-flash mode"
    print("[PASS] 11. --no-flash purity (0x003AD32A..0x003AD336 nopped, 5 patches)")


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="psv1_packer_test_") as td:
        tmp = Path(td)
        test_bit_exact_reconstruction(tmp)
        test_no_camif_mode(tmp)
        test_custom_resident_and_size(tmp)
        test_cstool_disassembly(tmp)
        test_safety_guards(tmp)
        test_minimal_builder(tmp)
        test_compact_rom_copy_and_emulation(tmp)
        test_compact_no_camif_and_emulation(tmp)
        test_extended_overlay_flash_build_and_sim(tmp)
        test_still_zebra_extended_l1_build_and_sim(tmp)
        test_no_flash_purity(tmp)
    print("ALL PSV1 PACKER CHECKS PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
