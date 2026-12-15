#!/usr/bin/env python3
# Recover an ELF vmlinux from an x86 bzImage (/usr/lib/modules/<kver>/vmlinuz).
#
# Why this exists: projectbluefin/dakota#1979 (2026-12-03) stopped
# shipping /usr/lib/modules/<kver>/vmlinux, and its boot layer now
# fails the upstream build if that file ever comes back. Both
# module-abi.py and gen-module-symvers.py read that file, so every
# base image since then broke the kernel-headers stage.
#
# The bzImage still carries the same kernel. Its compressed payload is
# vmlinux.bin, which arch/x86/boot/compressed/Makefile makes with
# `objcopy -R .comment -S vmlinux`: -S drops the symbol table and the
# non-allocated debug sections, but every SHF_ALLOC section survives.
# That includes everything the two scripts read for the kernel itself:
#
#   __ksymtab, __kflagstab, __ksymtab_strings   gen-module-symvers.py
#   .BTF                                        module-abi.py
#
# Neither script needs the kernel's .symtab (gen-module-symvers.py only
# reads .symtab from modules, which are untouched). Checked on the
# 2026-10-29 :testing base, which still shipped both files: the real
# vmlinux and the one recovered from its vmlinuz give a byte-identical
# Module.symvers (29414 exports) and the same struct module layout.
#
# The payload is located through the boot protocol header
# (Documentation/arch/x86/boot.rst), not by scanning for compression
# magic bytes, which could also match inside the setup code:
#
#   0x1f1  setup_sects     real-mode setup size, in 512-byte sectors
#                          (0 means 4); the protected-mode part starts
#                          at (setup_sects + 1) * 512
#   0x202  "HdrS"          header magic
#   0x206  version         boot protocol version; payload fields need
#                          2.08 or later
#   0x20e  kernel_version  offset - 0x200 of a NUL-terminated string
#                          starting with the kernel release
#   0x248  payload_offset  relative to the protected-mode start
#   0x24c  payload_length
#
# Secure Boot signing does not move any of this: sbsign adds the
# signature as a PE certificate table at the end of the file.
#
# The kernel's own scripts/extract-vmlinux does the same job, but it
# needs the kernel source, a shell, and one external decompressor per
# format. This stage runs in the base image with python3 only, the same
# constraint kernel_elf.py was written for.

"""Extract the ELF vmlinux from an x86 bzImage."""

import bz2
import lzma
import struct
import sys
import zlib

try:
    from compression import zstd
except ImportError:  # Python < 3.14
    zstd = None


class Unsupported(Exception):
    pass


def _gunzip(data):
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    return d.decompress(data)


def _bunzip2(data):
    return bz2.BZ2Decompressor().decompress(data)


def _unxz(data):
    return lzma.LZMADecompressor(format=lzma.FORMAT_XZ).decompress(data)


def _unlzma(data):
    return lzma.LZMADecompressor(format=lzma.FORMAT_ALONE).decompress(data)


def _unzstd(data):
    if zstd is None:
        raise Unsupported("the payload is zstd-compressed and this python3 "
                          "has no compression.zstd module (needs 3.14+)")
    return zstd.ZstdDecompressor().decompress(data)


# Each decompressor object stops at the end of its stream and ignores
# what follows: the kernel appends the uncompressed size (4 bytes,
# little-endian) after every format except gzip, which has its own.
DECOMPRESSORS = [
    (b"\x1f\x8b", "gzip", _gunzip),
    (b"\x28\xb5\x2f\xfd", "zstd", _unzstd),
    (b"\xfd7zXZ\x00", "xz", _unxz),
    (b"BZh", "bzip2", _bunzip2),
    (b"\x5d\x00\x00", "lzma", _unlzma),
]
NO_STDLIB = {
    b"\x02\x21\x4c\x18": "lz4",
    b"\x89LZO": "lzo",
}


def kernel_release(image):
    """The release string the bzImage header advertises, or None."""
    (ptr,) = struct.unpack_from("<H", image, 0x20e)
    if not ptr:
        return None
    start = ptr + 0x200
    end = image.find(b"\x00", start, start + 512)
    if end < 0:
        return None
    return image[start:end].decode("ascii", "replace").split(" ", 1)[0]


def extract(image, kver=None):
    if len(image) < 0x250 or image[0x202:0x206] != b"HdrS":
        raise Unsupported("not an x86 bzImage (no HdrS boot header)")
    (version,) = struct.unpack_from("<H", image, 0x206)
    if version < 0x0208:
        raise Unsupported(f"boot protocol {version >> 8}.{version & 0xff} "
                          f"predates payload_offset (needs 2.08)")

    release = kernel_release(image)
    if kver is not None and release != kver:
        raise Unsupported(f"bzImage is kernel {release!r}, expected {kver!r}")

    setup_sects = image[0x1f1] or 4
    pm_start = (setup_sects + 1) * 512
    offset, length = struct.unpack_from("<II", image, 0x248)
    payload = image[pm_start + offset:pm_start + offset + length]
    if len(payload) != length:
        raise Unsupported("payload_offset/payload_length point past the end "
                          "of the file")

    for magic, name in NO_STDLIB.items():
        if payload.startswith(magic):
            raise Unsupported(f"the payload is {name}-compressed, which "
                              f"python3's standard library cannot read")
    for magic, name, decompress in DECOMPRESSORS:
        if payload.startswith(magic):
            elf = decompress(payload)
            break
    else:
        raise Unsupported(f"unknown payload compression (starts with "
                          f"{payload[:6].hex()})")

    if elf[:4] != b"\x7fELF":
        raise Unsupported(f"{name} payload did not decompress to an ELF file")
    return name, release, elf


def main(argv):
    if len(argv) not in (3, 4):
        print(f"usage: {argv[0]} <vmlinuz> <out-vmlinux> [<kver>]",
              file=sys.stderr)
        return 2
    src, out = argv[1], argv[2]
    kver = argv[3] if len(argv) == 4 else None
    with open(src, "rb") as fh:
        image = fh.read()
    try:
        name, release, elf = extract(image, kver)
    except (Unsupported, OSError, EOFError, lzma.LZMAError, zlib.error,
            *((zstd.ZstdError,) if zstd else ())) as e:
        print(f"ERROR: {src}: {e}", file=sys.stderr)
        return 1
    with open(out, "wb") as fh:
        fh.write(elf)
    print(f"==> {src}: kernel {release}, {name} payload -> "
          f"{len(elf)} bytes of ELF in {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
