#!/usr/bin/env python3
"""Verify the integrity of tools/cfi-data (offline CFI metadata)."""

from __future__ import annotations

import hashlib
import json
import pathlib
import sys

EXPECTED_KMIS = [
    "android12-5.10",
    "android13-5.10",
    "android13-5.15",
    "android14-5.15",
    "android14-6.1",
    "android15-6.6",
    "android16-6.12",
    "android17-6.18-kg5",
    "android17-6.18-kg6",
]


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    root = pathlib.Path(__file__).resolve().parent / "cfi-data"
    manifest_path = root / "manifest.json"
    if not manifest_path.is_file():
        print(f"missing {manifest_path}", file=sys.stderr)
        return 1
    manifest = json.loads(manifest_path.read_text())
    listed = [x["kmi"] for x in manifest.get("kmis", [])]
    if listed != EXPECTED_KMIS:
        print(f"manifest KMI list mismatch: {listed} != {EXPECTED_KMIS}", file=sys.stderr)
        return 1
    errors = []
    for kmi in EXPECTED_KMIS:
        d = root / kmi
        meta_path = d / "meta.json"
        if not meta_path.is_file():
            errors.append(f"{kmi}: missing meta.json")
            continue
        meta = json.loads(meta_path.read_text())
        if meta.get("kmi") != kmi:
            errors.append(f"{kmi}: meta.kmi={meta.get('kmi')}")
        if meta.get("cfi_mode") not in ("legacy", "kcfi", "none"):
            errors.append(f"{kmi}: invalid cfi_mode={meta.get('cfi_mode')}")
        if not meta.get("cfi_enforced"):
            errors.append(f"{kmi}: cfi_enforced is false (strict CFI expected for all 9 GKI KMIs)")
        for res_name, entry in meta.get("resources", {}).items():
            p = d / entry["file"]
            if not p.is_file():
                errors.append(f"{kmi}: missing resource {entry['file']}")
                continue
            got = sha256_file(p)
            if got != entry["sha256"]:
                errors.append(f"{kmi}: {entry['file']} sha256 mismatch")
        # Check manifest hash fields match meta
        man = next(x for x in manifest["kmis"] if x["kmi"] == kmi)
        if man.get("vmlinux_sha256") != meta.get("vmlinux_sha256"):
            errors.append(f"{kmi}: manifest vmlinux_sha256 mismatch")
        if man.get("system_map_sha256") != meta.get("system_map_sha256"):
            errors.append(f"{kmi}: manifest system_map_sha256 mismatch")
    if errors:
        for e in errors:
            print(f"[FAIL] {e}")
        return 1
    print(f"[verify-cfi-data] PASS: {len(EXPECTED_KMIS)} KMIs, all resource checksums verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())