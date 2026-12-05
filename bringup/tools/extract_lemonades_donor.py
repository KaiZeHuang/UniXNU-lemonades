#!/usr/bin/env python3
"""Extract the pinned prelink donor from the iPadOS 17.7.11 kernelcache.

The donor is the fat kernelcache's single arm64 slice with the 28-byte fat
header removed. Its SHA-256 is pinned in board.toml and ipsw-inputs.json;
any mismatch is fatal, so a different IPSW build can never silently enter
the prelink.

Usage:
    python3 extract_lemonades_donor.py --output <path>
"""
import argparse
import hashlib
import json
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

BRINGUP = Path(__file__).resolve().parents[1]
ROOT = BRINGUP.parent
IM4P = BRINGUP / "donor/kernelcache.release.ipad7.im4p"
INPUTS = ROOT / "ipsw-inputs.json"


def der_length(data, index):
    first = data[index]
    if first < 0x80:
        return first, index + 1
    count = first & 0x7F
    if count == 0 or index + 1 + count > len(data):
        raise SystemExit("IM4P DER length is truncated")
    return int.from_bytes(data[index + 1:index + 1 + count], "big"), index + 1 + count


def lzfse_payload(data):
    if not data or data[0] != 0x30:
        raise SystemExit("kernelcache is not an IM4P SEQUENCE")
    length, index = der_length(data, 1)
    end = index + length
    if end > len(data):
        raise SystemExit("IM4P SEQUENCE extends past the file")
    while index < end:
        tag = data[index]
        size, body_at = der_length(data, index + 1)
        body = data[body_at:body_at + size]
        if tag == 0x04 and body.startswith(b"bvx2"):
            return body
        index = body_at + size
    raise SystemExit("IM4P has no OCTET STRING payload starting with bvx2")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    out = args.output.resolve()

    inputs = json.loads(INPUTS.read_text())
    pin = inputs["kernel_sha256"]
    expected_bytes = inputs["kernel_bytes"]
    component = next(c for c in inputs["components"] if c["component"] == "KernelCache")
    im4p_bytes = IM4P.read_bytes()
    actual_im4p = hashlib.sha256(im4p_bytes).hexdigest()
    if actual_im4p != component["sha256"] or len(im4p_bytes) != component["bytes"]:
        raise SystemExit(f"IM4P mismatch: {actual_im4p} / {len(im4p_bytes)}")

    payload = lzfse_payload(im4p_bytes)
    try:
        import lzfse
        fat = lzfse.decompress(payload)
    except ImportError:
        # macOS CI: brew install lzfse provides the CLI but not the module.
        cli = shutil.which("lzfse")
        if not cli:
            raise SystemExit("lzfse module or CLI is required (brew install lzfse)")
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "payload.bvx2"
            dst = Path(tmp) / "kernelcache.decompressed"
            src.write_bytes(payload)
            subprocess.run([cli, "-decode", "-i", str(src), "-o", str(dst)], check=True)
            fat = dst.read_bytes()
    if fat[:4] != b"\xca\xfe\xba\xbe":
        raise SystemExit("decompressed kernelcache is not a fat Mach-O")
    count = struct.unpack_from(">I", fat, 4)[0]
    if count != 1:
        raise SystemExit(f"expected exactly one fat slice, got {count}")
    cpu, sub, offset, size, align = struct.unpack_from(">5I", fat, 8)
    if (cpu, sub) != (0x100000C, 0) or offset != 28 or size != len(fat) - 28:
        raise SystemExit("unexpected fat slice layout")
    donor = fat[offset:offset + size]
    digest = hashlib.sha256(donor).hexdigest()
    if digest != pin or len(donor) != expected_bytes:
        raise SystemExit(f"donor mismatch: {digest} / {len(donor)}; expected {pin} / {expected_bytes}")

    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(donor)
    print(f"donor OK: {out} ({len(donor)} bytes, sha256 {digest})")


if __name__ == "__main__":
    main()
