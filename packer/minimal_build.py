#!/usr/bin/env python3
"""Minimal stock-chainload AUTOEXEC.BIN emitter for Canon PowerShot V1 (PSV11200 1.2.0).

Pure Python 3 standard library. Emits a minimal Thumb-2 stub at 0x00800000:
  ldr.w pc, [pc, #0]
  .word 0xE0100001
optionally embedding 04-CamifBin.bin DRAM sections (on by default, disable with --no-camif).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path
from typing import Dict, List, Optional

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import boot_bridge_psv1 as bridge  # noqa: E402

STOCK_ENTRY = 0xE0100001
STUB_BYTES = bytes.fromhex("dff800f0") + struct.pack("<I", STOCK_ENTRY)


def build_minimal(
    *,
    camif: Optional[bytes] = None,
    include_camif: bool = True,
    pad_align: int = 0x200,
) -> tuple[bytes, Dict[str, object]]:
    if pad_align <= 0 or (pad_align & (pad_align - 1)) != 0:
        raise ValueError(f"pad_align must be a positive power of 2, got {pad_align:#x}")

    dram_segs = []
    camif_info = None
    if include_camif:
        if camif is None:
            camif_bytes, camif_src = bridge._resolve_input_bytes(None, bridge.DEFAULT_CAMIF, "04-CamifBin.bin")
            camif_name = camif_src.name
        else:
            camif_bytes = camif
            camif_name = "<memory>"

        sections = bridge.parse_cmif(camif_bytes)
        sec_list = []
        for idx, raw_addr, phys_addr, size, payload in sections:
            embedded = bridge.LOAD_BASE <= phys_addr < 0x10000000
            file_off = phys_addr - bridge.LOAD_BASE if embedded else None
            sec_list.append(
                {
                    "index": idx,
                    "raw_addr": hex(raw_addr),
                    "phys_addr": hex(phys_addr),
                    "size": size,
                    "embedded": embedded,
                    "file_offset": hex(file_off) if file_off is not None else None,
                }
            )
            if embedded:
                assert file_off is not None
                dram_segs.append((idx, file_off, phys_addr, payload))
        camif_info = {
            "file": camif_name,
            "bytes": len(camif_bytes),
            "sha256": hashlib.sha256(camif_bytes).hexdigest(),
            "sections": sec_list,
        }

    occupied = [(0, len(STUB_BYTES), "minimal_stub")]
    for idx, f_off, phys_addr, payload in dram_segs:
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
    image[0 : len(STUB_BYTES)] = STUB_BYTES
    for _, f_off, _, payload in dram_segs:
        image[f_off : f_off + len(payload)] = payload

    out_bytes = bytes(image)
    manifest: Dict[str, object] = {
        "version": "psv1-minimal-v1",
        "camera": "Canon PowerShot V1",
        "firmware": "1.2.0 (PSV11200)",
        "architecture": "ARMv7-R Thumb-2",
        "load_address": hex(bridge.LOAD_BASE),
        "branch_target": hex(STOCK_ENTRY),
        "camif": camif_info,
        "files": [
            {
                "file": "AUTOEXEC.BIN",
                "size": len(out_bytes),
                "sha256": hashlib.sha256(out_bytes).hexdigest(),
            }
        ],
    }
    return out_bytes, manifest


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True, help="Output directory")
    parser.add_argument("--camif", type=Path, default=None, help="Path to 04-CamifBin.bin")
    parser.add_argument("--no-camif", action="store_true", help="Omit 04-CamifBin.bin DRAM sections")
    parser.add_argument("--pad-align", type=bridge.parse_int, default=0x200, help="File alignment (default 0x200)")
    parser.add_argument("--force", action="store_true", help="Overwrite existing differing files")
    args = parser.parse_args(argv)

    camif_bytes = None
    if not args.no_camif:
        camif_bytes, _ = bridge._resolve_input_bytes(args.camif, bridge.DEFAULT_CAMIF, "04-CamifBin.bin")

    image, manifest = build_minimal(
        camif=camif_bytes,
        include_camif=not args.no_camif,
        pad_align=args.pad_align,
    )
    args.out.mkdir(parents=True, exist_ok=True)
    contents = {
        "AUTOEXEC.BIN": image,
        "manifest.json": (json.dumps(manifest, indent=2) + "\n").encode("utf-8"),
    }
    if not args.force:
        for name, data in contents.items():
            dest = args.out / name
            if dest.exists() and dest.read_bytes() != data:
                raise FileExistsError(f"Refusing to overwrite different file (use --force): {dest}")
    for name, data in contents.items():
        (args.out / name).write_bytes(data)

    print(json.dumps(manifest["files"], indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
