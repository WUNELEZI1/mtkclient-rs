#!/usr/bin/env python3
"""Build the single compressed Magisk component bundle embedded in mtkclient-rs.

Only the allowlisted arm64 injectable components are stored (no DEX/resources/
other ABIs/libmagiskboot). The LZMA2 parameters are tuned for the smallest
output that fs_toolkit's in-house xz decoder accepts.

Usage: build_magisk_bundle.py <Magisk-vX.Y.apk> <tag> [out.xz]
"""
import hashlib
import lzma
import struct
import sys
import zipfile

COMPONENTS = (
    "lib/arm64-v8a/libmagiskinit.so",
    "lib/arm64-v8a/libmagisk.so",
    "lib/arm64-v8a/libinit-ld.so",
)
MAGIC = b"MTKMGPK1"


def main() -> None:
    if len(sys.argv) < 3:
        raise SystemExit(__doc__)
    apk_path, tag = sys.argv[1], sys.argv[2]
    out_path = sys.argv[3] if len(sys.argv) > 3 else "assets/magisk_bundle.xz"
    tag_bytes = tag.encode("utf-8")
    with zipfile.ZipFile(apk_path) as zf:
        parts = [zf.read(name) for name in COMPONENTS]
    pack = MAGIC + struct.pack("<H", len(tag_bytes)) + tag_bytes
    for part in parts:
        pack += struct.pack("<I", len(part)) + part
    filters = [{
        "id": lzma.FILTER_LZMA2,
        "preset": 9 | lzma.PRESET_EXTREME,
        "lc": 4,
        "lp": 0,
        "pb": 2,
    }]
    comp = lzma.compress(
        pack, format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC32, filters=filters
    )
    with open(out_path, "wb") as f:
        f.write(comp)
    print(f"wrote {out_path}: {len(comp)} bytes (raw {len(pack)})")
    print(f"tag: {tag}")
    print(f"bundle sha256: {hashlib.sha256(comp).hexdigest()}")
    for name, part in zip(COMPONENTS, parts):
        print(f"  {name}: {len(part)} bytes sha256={hashlib.sha256(part).hexdigest()}")


if __name__ == "__main__":
    main()
