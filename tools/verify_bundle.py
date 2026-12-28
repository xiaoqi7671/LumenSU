#!/usr/bin/env python3
"""Verify that the release manager APK, embedded ksud and kernel modules recognize each other.

This mirrors the two parsers that decide "manager is trusted":

  * kernel/manager/apk_sign.c::check_v2_signature()
    (v2-only signing block, exact certificate size + SHA-256)
  * userspace/ksud/src/apk_sign.rs::get_apk_signature()
    (prefers v2; returns certificate size + SHA-256)

It also checks the package name / versionCode / embedded ksud / kernel module
strings so a version or package drift is caught before flashing.

Usage:
  python3 tools/verify_bundle.py \
      --apk dist/LumenSU-...-arm64-v8a-release.apk \
      --abi arm64-v8a \
      --ksud-lib-name libxxxxxxxxxx.so \
      --ksud-standalone dist/ksud-aarch64-linux-android \
      --version-code 41089 \
      --package-name com.lumensu \
      --expected-cert-size 0x311 \
      --expected-cert-sha256 e748... \
      --aapt2 "$ANDROID_SDK_ROOT/build-tools/37.0.0/aapt2" \
      --lkm lkm-assets/*_kernelsu.ko
"""

from __future__ import annotations

import argparse
import hashlib
import pathlib
import re
import struct
import subprocess
import sys
import zipfile

KERNEL_MAX_CERT_SIZE = 8192
APK_SIG_BLOCK_MAGIC = b"APK Sig Block 42"
V2_BLOCK_ID = 0x7109871A
VERITY_PADDING_ID = 0x42726577
V3_BLOCK_ID = 0xF05368C0
V31_BLOCK_ID = 0x1B93AD61

ELF_ABI = {
    "arm64-v8a": (2, 183),   # 64-bit little endian, EM_AARCH64
    "armeabi-v7a": (1, 40),  # 32-bit little endian, EM_ARM
    "x86_64": (2, 62),       # 64-bit little endian, EM_X86_64
    "riscv64": (2, 243),     # 64-bit little endian, EM_RISCV
}


class VerifyError(Exception):
    pass


class Checker:
    def __init__(self):
        self.failures: list[str] = []
        self.notes: list[str] = []

    def fail(self, msg: str):
        self.failures.append(msg)
        print(f"[FAIL] {msg}")

    def ok(self, msg: str):
        self.notes.append(msg)
        print(f"[ OK ] {msg}")


def find_eocd(data: bytes) -> int:
    file_size = len(data)
    if file_size < 22:
        raise VerifyError("file too small for a zip")
    for i in range(0, 0x10000):
        pos = file_size - i - 2
        if pos < 0:
            break
        comment_size = struct.unpack_from("<H", data, pos)[0]
        if comment_size != i:
            continue
        eocd = pos - 20  # comment-length field is at eocd+20
        if eocd < 0:
            continue
        magic = struct.unpack_from("<I", data, eocd)[0]
        if magic == 0x06054B50:
            return eocd
    raise VerifyError("cannot find EOCD")


class LengthReader:
    def __init__(self, buf: bytes, pos: int = 0, end: int | None = None):
        self.buf = buf
        self.pos = pos
        self.end = len(buf) if end is None else end

    def u32(self) -> int:
        if self.pos + 4 > self.end:
            raise VerifyError("truncated u32")
        v = struct.unpack_from("<I", self.buf, self.pos)[0]
        self.pos += 4
        return v

    def read(self, n: int) -> bytes:
        if self.pos + n > self.end:
            raise VerifyError("truncated bytes")
        v = self.buf[self.pos:self.pos + n]
        self.pos += n
        return v

    def length_prefixed_end(self) -> int:
        n = self.u32()
        if n > self.end - self.pos:
            raise VerifyError("length-prefixed field exceeds container")
        return self.pos + n


def parse_v2_block(value: bytes) -> tuple[int, str]:
    """Parse v2 signature block exactly like kernel check_block() / ksud."""
    r = LengthReader(value)
    signers_end = r.length_prefixed_end()
    signer_end = r.length_prefixed_end()
    signed_data_end = r.length_prefixed_end()
    digests_end = r.length_prefixed_end()
    r.pos = digests_end
    certificates_end = r.length_prefixed_end()
    cert_size = r.u32()
    if cert_size > certificates_end - r.pos:
        raise VerifyError("certificate size exceeds certificates section")
    cert = r.read(cert_size)
    return cert_size, hashlib.sha256(cert).hexdigest()


def parse_ksud_signature(value: bytes) -> tuple[int, str]:
    """Mirror userspace/ksud/src/apk_sign.rs::calc_cert_sha256() on a v2/v3 block."""
    r = LengthReader(value)
    # ksud reads signer sequence len then signer len etc.  The outer sequence
    # length was already consumed by the pair reader in Rust.
    _ = r.u32()  # signer sequence length
    _ = r.u32()  # first signer length
    _ = r.u32()  # signed data length
    digests_len = r.u32()
    r.pos += digests_len
    _ = r.u32()  # certificates length
    cert_len = r.u32()
    cert = r.read(cert_len)
    return cert_len, hashlib.sha256(cert).hexdigest()


def inspect_apk_signature(path: pathlib.Path, expected_size: int, expected_hash: str) -> dict:
    data = path.read_bytes()
    eocd = find_eocd(data)
    # Mirror kernel ZIP64 rejection.
    if eocd >= 20:
        z64 = struct.unpack_from("<I", data, eocd - 20)[0]
        if z64 == 0x07064B50:
            raise VerifyError("ZIP64 archive rejected by kernel parser")
    cd_size, cd_offset = struct.unpack_from("<II", data, eocd + 12)
    if cd_offset > eocd or cd_size != eocd - cd_offset:
        raise VerifyError(f"bad central directory bounds: off={cd_offset} size={cd_size} eocd={eocd}")
    if cd_offset < 0x20:
        raise VerifyError("central directory too close to start")
    if data[cd_offset - 16:cd_offset] != APK_SIG_BLOCK_MAGIC:
        raise VerifyError("missing APK Signing Block magic")
    size_at_end = struct.unpack_from("<Q", data, cd_offset - 24)[0]
    if size_at_end < 0x18 or size_at_end > (cd_offset - 8):
        raise VerifyError("invalid APK Signing Block size")
    block_start = cd_offset - size_at_end - 8
    size_at_head = struct.unpack_from("<Q", data, block_start)[0]
    if size_at_head != size_at_end:
        raise VerifyError("APK Signing Block header/footer sizes differ")
    pairs_end = cd_offset - 24
    pos = block_start + 8
    v2_values = []
    other_ids = []
    v2_count = 0
    while pos < pairs_end:
        if pos + 8 > pairs_end:
            raise VerifyError("truncated signing block pair length")
        pair_len = struct.unpack_from("<Q", data, pos)[0]
        pos += 8
        if pair_len < 4 or pair_len > pairs_end - pos:
            raise VerifyError("invalid signing block pair length")
        pair_end = pos + pair_len
        pair_id = struct.unpack_from("<I", data, pos)[0]
        pos += 4
        if pair_id == V2_BLOCK_ID:
            v2_count += 1
            v2_values.append(data[pos:pair_end])
        elif pair_id == VERITY_PADDING_ID:
            pass
        else:
            other_ids.append(pair_id)
        pos = pair_end
    if pos != pairs_end:
        raise VerifyError("signing block pairs did not end at central directory")
    if v2_count != 1:
        raise VerifyError(f"kernel requires exactly one v2 signature block, found {v2_count}")
    # Kernel parser rejects ANY block id other than v2 / verity padding.
    if other_ids:
        ids = ", ".join(f"0x{x:08x}" for x in other_ids)
        raise VerifyError(f"kernel v2-only parser rejects extra signing block id(s): {ids}")
    v2_size, v2_hash = parse_v2_block(v2_values[0])
    ksud_size, ksud_hash = parse_ksud_signature(v2_values[0])
    if (v2_size, v2_hash) != (ksud_size, ksud_hash):
        raise VerifyError(
            f"kernel and ksud signature parsers disagree: kernel={(hex(v2_size), v2_hash)} ksud={(hex(ksud_size), ksud_hash)}"
        )
    if v2_size != expected_size:
        raise VerifyError(f"v2 certificate size {hex(v2_size)} != expected {hex(expected_size)}")
    if v2_hash != expected_hash.lower():
        raise VerifyError(f"v2 certificate sha256 {v2_hash} != expected {expected_hash.lower()}")
    return {
        "cert_size": v2_size,
        "cert_sha256": v2_hash,
        "ksud_cert_size": ksud_size,
        "ksud_cert_sha256": ksud_hash,
        "block_start": block_start,
    }


def inspect_aapt2(aapt2: str, apk: pathlib.Path, expected_package: str, expected_version: int, expected_label: str | None):
    try:
        out = subprocess.check_output([aapt2, "dump", "badging", str(apk)], stderr=subprocess.STDOUT, text=True)
    except (OSError, subprocess.CalledProcessError) as e:
        raise VerifyError(f"aapt2 dump badging failed: {e}")
    first = out.splitlines()[0] if out.splitlines() else ""
    pm = re.search(r"package: name='([^']+)' versionCode='([^']+)'", first)
    if not pm:
        raise VerifyError(f"cannot parse package/versionCode from aapt2 output: {first}")
    pkg, ver = pm.group(1), int(pm.group(2))
    if pkg != expected_package:
        raise VerifyError(f"APK package name {pkg!r} != expected {expected_package!r}")
    if ver != expected_version:
        raise VerifyError(f"APK versionCode {ver} != expected {expected_version}")
    if expected_label and f"application-label:'{expected_label}'" not in out:
        raise VerifyError(f"APK application-label does not contain {expected_label!r}")
    lm = re.search(r"application-label:'([^']*)'", out)
    return pkg, ver, lm.group(1) if lm else None


def inspect_elf(path: pathlib.Path, expected_abi: str | None = None):
    data = path.read_bytes()
    if data[:4] != b"\x7fELF" or len(data) < 20:
        raise VerifyError(f"{path} is not an ELF file")
    ei_class = data[4]
    ei_data = data[5]
    machine = struct.unpack_from("<H", data, 18)[0]
    if ei_data != 1:
        raise VerifyError(f"{path}: big-endian ELF not supported on Android")
    if expected_abi:
        want_class, want_machine = ELF_ABI[expected_abi]
        if ei_class != want_class or machine != want_machine:
            raise VerifyError(
                f"{path} ELF class/machine ({ei_class}/{machine}) does not match ABI {expected_abi} ({want_class}/{want_machine})"
            )
    return data


def inspect_ksud(data: bytes, expected_package: str, version_code: int, name: str):
    if expected_package.encode() not in data:
        raise VerifyError(f"{name}: default package name {expected_package!r} not found in ksud binary")
    if str(version_code).encode() not in data:
        raise VerifyError(f"{name}: versionCode {version_code} not found in ksud binary")


def inspect_lkm(path: pathlib.Path, package: str, expected_hash: str, version_code: int):
    data = inspect_elf(path)
    checks = [
        (b"ELF", "ELF magic"),
        (f"welcome to KernelSU version {version_code}".encode(), "kernel version string"),
        (package.encode(), "package name"),
        (expected_hash.encode(), "manager signature sha256"),
    ]
    for needle, what in checks:
        if needle not in data:
            raise VerifyError(f"{path.name}: missing {what} ({needle!r})")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--apk", required=True, type=pathlib.Path)
    ap.add_argument("--abi", required=True, choices=sorted(ELF_ABI))
    ap.add_argument("--ksud-lib-name", required=True)
    ap.add_argument("--ksud-standalone", type=pathlib.Path)
    ap.add_argument("--version-code", required=True, type=int)
    ap.add_argument("--package-name", default="com.lumensu")
    ap.add_argument("--app-label", default="LumenSU")
    ap.add_argument("--expected-cert-size", required=True, help="hex or decimal, e.g. 0x311")
    ap.add_argument("--expected-cert-sha256", required=True)
    ap.add_argument("--aapt2", required=True)
    ap.add_argument("--lkm", nargs="*", type=pathlib.Path, default=[])
    ap.add_argument("--expected-so-count", type=int, default=None)
    args = ap.parse_args()

    checker = Checker()
    expected_size = int(args.expected_cert_size, 0)
    expected_hash = args.expected_cert_sha256.lower()
    try:
        sig = inspect_apk_signature(args.apk, expected_size, expected_hash)
        checker.ok(
            f"APK 签名互认: kernel v2 parser / ksud parser 均得到 size={hex(sig['cert_size'])} "
            f"sha256={sig['cert_sha256']}"
        )
    except VerifyError as e:
        checker.fail(f"APK 签名解析/互认失败: {e}")

    try:
        pkg, ver, label = inspect_aapt2(
            args.aapt2, args.apk, args.package_name, args.version_code, args.app_label
        )
        checker.ok(f"APK 身份: package={pkg} versionCode={ver} label={label}")
    except VerifyError as e:
        checker.fail(str(e))

    try:
        with zipfile.ZipFile(args.apk) as zf:
            names = zf.namelist()
            libs = [n for n in names if n.startswith("lib/")]
            if not libs:
                raise VerifyError("APK contains no lib/ entries")
            abi_dirs = sorted({n.split("/")[1] for n in libs})
            if abi_dirs != [args.abi]:
                raise VerifyError(f"APK contains ABI dirs {abi_dirs}, expected [{args.abi}]")
            if args.expected_so_count is not None:
                so_count = sum(1 for n in libs if n.endswith(".so"))
                if so_count != args.expected_so_count:
                    raise VerifyError(f"APK contains {so_count} .so files, expected {args.expected_so_count}")
            ksud_entry = f"lib/{args.abi}/{args.ksud_lib_name}"
            if ksud_entry not in names:
                raise VerifyError(f"embedded ksud entry {ksud_entry} missing from APK")
            ksud_data = zf.read(ksud_entry)
        inspect_elf_bytes = ksud_data
        if ksud_data[:4] != b"\x7fELF":
            raise VerifyError("embedded ksud is not an ELF")
        want_class, want_machine = ELF_ABI[args.abi]
        got_class, got_machine = ksud_data[4], struct.unpack_from("<H", ksud_data, 18)[0]
        if (got_class, got_machine) != (want_class, want_machine):
            raise VerifyError(
                f"embedded ksud ELF class/machine ({got_class}/{got_machine}) != ABI {args.abi} ({want_class}/{want_machine})"
            )
        inspect_ksud(ksud_data, args.package_name, args.version_code, f"embedded ksud {args.abi}")
        if args.ksud_standalone:
            standalone = args.ksud_standalone.read_bytes()
            if hashlib.sha256(standalone).digest() != hashlib.sha256(ksud_data).digest():
                raise VerifyError(f"standalone {args.ksud_standalone} differs from APK-embedded ksud")
            inspect_ksud(standalone, args.package_name, args.version_code, str(args.ksud_standalone))
        checker.ok(
            f"APK 内嵌 ksud 与独立 ksud 一致，ELF 架构匹配 {args.abi}，包含 package={args.package_name} 与 versionCode={args.version_code}"
        )
    except VerifyError as e:
        checker.fail(f"APK/ksud 检查失败: {e}")

    lkm_paths: list[pathlib.Path] = []
    for item in args.lkm:
        if item.is_dir():
            lkm_paths.extend(sorted(item.glob("*_kernelsu.ko")))
        else:
            lkm_paths.append(item)
    if lkm_paths:
        try:
            for p in lkm_paths:
                if not p.is_file():
                    raise VerifyError(f"LKM not found: {p}")
                inspect_lkm(p, args.package_name, expected_hash, args.version_code)
            checker.ok(f"{len(lkm_paths)} 个 kernelsu.ko 均包含相同 package / versionCode / 签名哈希")
        except VerifyError as e:
            checker.fail(f"内核模块与管理器互认检查失败: {e}")
    else:
        checker.notes.append("未提供 --lkm，跳过 kernelsu.ko 互认检查")

    if checker.failures:
        print(f"[verify-bundle] RESULT: FAIL ({len(checker.failures)} failure(s))")
        return 1
    print("[verify-bundle] RESULT: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())