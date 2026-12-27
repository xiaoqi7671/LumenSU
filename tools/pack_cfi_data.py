#!/usr/bin/env python3
"""Pack compact offline CFI metadata from a full DDK kdir directory.

The full DDK kdir contains vmlinux / System.map / .config but is way too big
to commit.  This script extracts only what tools/cfi_check.py needs:

    meta.json          CFI mode, important config flags, symbol addresses
    symbols.xz         System.map + KCFI type hash (when available)
    cfi_check.xz       legacy CFI __cfi_check dispatch code (when available)
    config.xz          compressed .config for reference

Usage:
    python3 tools/pack_cfi_data.py --kmi android12-5.10 \
        --kdir /path/to/full-kdir --out tools/cfi-data/android12-5.10
"""

from __future__ import annotations

import argparse
import hashlib
import json
import lzma
import pathlib
import re
import struct

from elftools.elf.elffile import ELFFile


CONFIG_KEYS = (
    "CONFIG_CFI_CLANG",
    "CONFIG_CFI_CLANG_SHADOW",
    "CONFIG_CFI",
    "CONFIG_CFI_PERMISSIVE",
    "CONFIG_CFI_ICALL_NORMALIZE_INTEGERS",
    "CONFIG_KCFI",
    "CONFIG_ARM64_BTI",
    "CONFIG_ARM64_PTR_AUTH",
    "CONFIG_LTO_CLANG",
    "CONFIG_LTO_CLANG_FULL",
    "CONFIG_LTO_CLANG_THIN",
)


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_config(path: pathlib.Path) -> dict[str, str]:
    result: dict[str, str] = {}
    for line in path.read_text(errors="replace").splitlines():
        if not line or line.startswith("#"):
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            result[k] = v
    return result


def read_config(path: pathlib.Path) -> dict[str, str | bool]:
    raw = parse_config(path)
    out: dict[str, str | bool] = {}
    for key in CONFIG_KEYS:
        out[key] = raw.get(key, "n") == "y"
    # Keep raw values where non-bool (e.g. shadow base/size).
    for key in (
        "CONFIG_CFI_CLANG_SHADOW_OFFSET",
        "CONFIG_CFI_CLANG_SHADOW_SIZE",
    ):
        if key in raw:
            out[key] = raw[key]
    return out


def load_symbols(path: pathlib.Path):
    symbols = []
    for line in path.read_text(errors="replace").splitlines():
        parts = line.split(None, 2)
        if len(parts) != 3:
            continue
        addr_s, kind, name = parts
        try:
            addr = int(addr_s, 16)
        except ValueError:
            continue
        symbols.append((addr, kind, name))
    return symbols


class VmlinuxReader:
    def __init__(self, path: pathlib.Path):
        self._f = open(path, "rb")
        self.elf = ELFFile(self._f)
        self.sections = []
        for sec in self.elf.iter_sections():
            size = sec["sh_size"]
            addr = sec["sh_addr"]
            if size == 0 or addr == 0:
                continue
            self.sections.append((addr, addr + size, sec))
        self.sections.sort(key=lambda x: x[0])
        self._cache: dict[int, bytes] = {}

    def _data(self, sec) -> bytes:
        key = sec["sh_offset"]
        if key not in self._cache:
            self._cache[key] = sec.data()
        return self._cache[key]

    def read(self, addr: int, size: int):
        for start, end, sec in self.sections:
            if start <= addr and addr + size <= end:
                data = self._data(sec)
                off = addr - start
                return data[off : off + size]
        return None

    def symbol_addr(self, name: str):
        symtab = self.elf.get_section_by_name(".symtab")
        if symtab is None:
            return None
        syms = symtab.get_symbol_by_name(name)
        if not syms:
            return None
        sym = syms[0]
        return int(sym["st_value"]), int(sym["st_size"])


def symbol_typeid(reader: VmlinuxReader, addr: int) -> str:
    raw = reader.read(addr - 4, 4)
    if raw is None or len(raw) != 4:
        return "--------"
    return raw.hex()


def write_xz(path: pathlib.Path, data: bytes) -> None:
    with lzma.open(path, "wb", preset=6) as f:
        f.write(data)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--kmi", required=True)
    ap.add_argument("--kdir", required=True, type=pathlib.Path)
    ap.add_argument("--out", required=True, type=pathlib.Path)
    args = ap.parse_args()

    kdir: pathlib.Path = args.kdir
    out: pathlib.Path = args.out
    out.mkdir(parents=True, exist_ok=True)

    vmlinux_path = kdir / "vmlinux"
    config_path = kdir / ".config"
    map_path = kdir / "System.map"
    for p in (vmlinux_path, config_path, map_path):
        if not p.is_file():
            raise SystemExit(f"missing {p}")

    cfg = read_config(config_path)

    if cfg.get("CONFIG_CFI_CLANG") is True or cfg.get("CONFIG_CFI") is True:
        if cfg.get("CONFIG_CFI_CLANG_SHADOW") is True:
            cfi_mode = "legacy"
        else:
            cfi_mode = "kcfi"
    else:
        cfi_mode = "none"

    reader = VmlinuxReader(vmlinux_path)
    symbols = load_symbols(map_path)

    lines = []
    kcfi_count = 0
    for addr, kind, name in symbols:
        prefix = "--------"
        if cfi_mode == "kcfi" and kind in "TtWw":
            got = symbol_typeid(reader, addr)
            if got != "--------":
                prefix = got
                kcfi_count += 1
        lines.append(f"{addr:016x} {kind} {prefix} {name}\n")
    write_xz(out / "symbols.xz", "".join(lines).encode())

    write_xz(out / "config.xz", config_path.read_bytes())

    legacy: dict[str, object] = {}
    if cfi_mode == "legacy":
        check = reader.symbol_addr("__cfi_check")
        jt_start = reader.symbol_addr("__cfi_jt_start")
        jt_end = reader.symbol_addr("__cfi_jt_end")
        if not check or check[1] == 0:
            raise SystemExit("legacy CFI vmlinux missing __cfi_check")
        code = reader.read(check[0], check[1])
        if code is None:
            raise SystemExit("cannot read __cfi_check bytes")
        write_xz(out / "cfi_check.xz", code)
        legacy = {
            "__cfi_check_addr": f"0x{check[0]:x}",
            "__cfi_check_size": check[1],
            "__cfi_check_sha256": hashlib.sha256(code).hexdigest(),
            "__cfi_jt_start": f"0x{jt_start[0]:x}" if jt_start else None,
            "__cfi_jt_end": f"0x{jt_end[0]:x}" if jt_end else None,
        }
    else:
        (out / "cfi_check.xz").unlink(missing_ok=True)

    meta = {
        "schema": 1,
        "kmi": args.kmi,
        "cfi_mode": cfi_mode,
        "cfi_enforced": cfi_mode != "none" and not cfg.get("CONFIG_CFI_PERMISSIVE", False),
        "config": cfg,
        "vmlinux_sha256": sha256_file(vmlinux_path),
        "system_map_sha256": sha256_file(map_path),
        "symbol_count": len(symbols),
        "kcfi_typed_symbol_count": kcfi_count,
        "resources": {
            "symbols": {
                "file": "symbols.xz",
                "sha256": sha256_file(out / "symbols.xz"),
            },
            "config": {
                "file": "config.xz",
                "sha256": sha256_file(out / "config.xz"),
            },
        },
        **legacy,
    }
    if legacy:
        meta["resources"]["cfi_check"] = {
            "file": "cfi_check.xz",
            "sha256": sha256_file(out / "cfi_check.xz"),
        }
    (out / "meta.json").write_text(json.dumps(meta, indent=2, ensure_ascii=False) + "\n")
    print(json.dumps(meta, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())