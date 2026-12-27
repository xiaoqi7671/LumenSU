#!/usr/bin/env python3
"""Offline CFI compatibility checker for LumenSU kernel modules.

This checker uses the compact per-KMI metadata in tools/cfi-data/ (packed from
full DDK kdirs by tools/pack_cfi_data.py).  It runs completely offline and does
not need a full vmlinux checkout or a device.

Checks:
  * module CFI instrumentation matches the KMI CFI mode (legacy shadow CFI vs KCFI)
  * legacy CFI: every __cfi_slowpath* call whose target is statically or
    kallsyms-derived can satisfy the KMI's real __cfi_check() dispatch code
    (emulated from the packed __cfi_check machine code)
  * legacy CFI: data relocations to module text functions must target compiler
    generated ".cfi_jt" thunks, not raw function entries / gate templates
  * KCFI: indirect call sites compare target-4 type hashes; statically known
    module targets and runtime kallsyms-resolved kernel symbols are checked
    against the packed System.map + KCFI type hash data
  * permanent gates: raw module_alloc gate callbacks are rejected because both
    legacy CFI and KCFI kernel call sites validate the callback address
    before entering it; the gate page has no valid CFI target metadata

Exit status: 0 if all checks pass, 1 if any FAIL, 2 for invalid arguments/data.
"""

from __future__ import annotations

import argparse
import bisect
import hashlib
import json
import lzma
import pathlib
import re
import struct
import sys
from dataclasses import dataclass, field

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from capstone.arm64 import ARM64_OP_IMM, ARM64_OP_REG
from elftools.elf.elffile import ELFFile


DEFAULT_DATA_DIR = pathlib.Path(__file__).resolve().parent / "cfi-data"
LEGACY_RESOLVER_RE = re.compile(
    r"(kallsyms|find_kernel_symbol|find_symbol|resolve_symbol|lookup_symbol|sukisu_.*symbol|ksu_.*symbol|kallsyms_lookup_name)",
    re.I,
)


@dataclass
class Issue:
    level: str  # FAIL / WARN / INFO
    code: str
    message: str
    details: dict = field(default_factory=dict)


class Report:
    def __init__(self, kmi: str, ko: pathlib.Path):
        self.kmi = kmi
        self.ko = ko
        self.issues: list[Issue] = []

    def fail(self, code: str, message: str, **details):
        self.issues.append(Issue("FAIL", code, message, details))

    def warn(self, code: str, message: str, **details):
        self.issues.append(Issue("WARN", code, message, details))

    def info(self, code: str, message: str, **details):
        self.issues.append(Issue("INFO", code, message, details))

    def failures(self):
        return [x for x in self.issues if x.level == "FAIL"]

    def print(self):
        fails = self.failures()
        warns = [x for x in self.issues if x.level == "WARN"]
        print(f"[cfi-check] KMI={self.kmi} ko={self.ko}")
        for issue in self.issues:
            print(f"[{issue.level}] {issue.code}: {issue.message}")
        if fails:
            print(f"[cfi-check] RESULT: FAIL ({len(fails)} failure(s), {len(warns)} warning(s))")
        else:
            print(f"[cfi-check] RESULT: PASS ({len(warns)} warning(s))")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_resource(meta_dir: pathlib.Path, meta: dict, res_name: str) -> bytes:
    entry = meta["resources"][res_name]
    path = meta_dir / entry["file"]
    data = path.read_bytes()
    got = sha256_bytes(data)
    if got != entry["sha256"]:
        raise ValueError(f"resource {path} sha256 mismatch: expected {entry['sha256']} got {got}")
    return lzma.decompress(data) if path.suffix == ".xz" else data


def load_symbols(data: bytes) -> dict[str, list[tuple[int, str, str]]]:
    """Return name -> [(addr, kind, kcfi_prefix_hex)] from compressed symbols file."""
    out: dict[str, list[tuple[int, str, str]]] = {}
    for line in data.decode(errors="replace").splitlines():
        parts = line.split()
        if len(parts) != 4:
            continue
        addr_s, kind, prefix, name = parts
        try:
            addr = int(addr_s, 16)
        except ValueError:
            continue
        out.setdefault(name, []).append((addr, kind, prefix))
    return out


# ---------------------------------------------------------------------------
# ARM64 helpers


def reg_name(insn, idx: int) -> str | None:
    if idx >= len(insn.operands):
        return None
    op = insn.operands[idx]
    if op.type != ARM64_OP_REG:
        return None
    return insn.reg_name(op.reg)


def reg_base(name: str | None) -> str | None:
    if not name:
        return None
    m = re.match(r"^[xw](\d+)$", name)
    if m:
        return f"x{m.group(1)}"
    return name


def imm_value(insn, idx: int) -> int | None:
    if idx >= len(insn.operands):
        return None
    op = insn.operands[idx]
    if op.type != ARM64_OP_IMM:
        return None
    return op.imm & 0xFFFFFFFFFFFFFFFF


def is_write_to(insn, target: str) -> bool:
    """Best-effort check whether instruction writes target x-register."""
    if not insn.operands:
        return False
    if insn.mnemonic in ("cmp", "cmn", "tst", "b", "b.eq", "b.ne", "b.le", "b.gt", "b.ge", "b.lt",
                         "b.lo", "b.ls", "b.hi", "b.hs", "cbz", "cbnz", "tbz", "tbnz", "str", "stp",
                         "stur", "sturb", "sturh", "ret", "br", "blr", "bl", "bti", "paciasp", "autiasp", "nop", "brk"):
        # Conditional branches etc. do not write gp registers; bl writes x30 but not x0-x18.
        return False
    first = reg_base(reg_name(insn, 0))
    return first == target


class LegacyCfiCheck:
    """Emulator for legacy CFI __cfi_check(typeid, target)."""

    def __init__(self, code: bytes, base: int):
        self.base = base
        self.code = code
        self.end = base + len(code)
        self.md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        self.md.detail = True
        self.insns = {}
        for insn in self.md.disasm(code, base):
            self.insns[insn.address] = insn

    def check(self, typeid: int, target: int, max_steps: int = 200000) -> bool:
        x = [0] * 31
        x[0] = typeid & 0xFFFFFFFFFFFFFFFF
        x[1] = target & 0xFFFFFFFFFFFFFFFF
        pc = self.base
        flags_n = flags_z = 0
        cmp_a = cmp_b = 0

        def get_reg(name):
            base = reg_base(name)
            if base and base.startswith("x"):
                idx = int(base[1:])
                return x[idx] if idx < 31 else 0
            return 0

        def set_reg(name, val):
            base = reg_base(name)
            if base and base.startswith("x"):
                idx = int(base[1:])
                if idx < 31:
                    x[idx] = val & 0xFFFFFFFFFFFFFFFF

        for _ in range(max_steps):
            insn = self.insns.get(pc)
            if insn is None:
                return False
            m = insn.mnemonic
            nxt = pc + insn.size
            if m in ("ret",):
                return True
            if m in ("bl",):
                # __cfi_check failure path tail-calls the slowpath/fail handler.
                return False
            if m in ("bti", "paciasp", "autiasp", "nop"):
                pc = nxt
                continue
            if m == "b":
                imm = imm_value(insn, 0)
                if imm is None:
                    return False
                pc = imm
                continue
            if m.startswith("b."):
                cond = m[2:]
                take = False
                if cond == "eq":
                    take = flags_z == 1
                elif cond == "ne":
                    take = flags_z == 0
                elif cond == "le":
                    take = flags_z == 1 or ((cmp_a - cmp_b) & (1 << 63)) != 0
                elif cond == "gt":
                    take = flags_z == 0 and ((cmp_a - cmp_b) & (1 << 63)) == 0
                elif cond == "lo":
                    take = cmp_a < cmp_b
                elif cond == "ls":
                    take = cmp_a <= cmp_b
                elif cond == "hs":
                    take = cmp_a >= cmp_b
                elif cond == "hi":
                    take = cmp_a > cmp_b
                else:
                    return False
                if take:
                    imm = imm_value(insn, 0)
                    if imm is None:
                        return False
                    pc = imm
                else:
                    pc = nxt
                continue
            if m == "mov":
                dst = reg_name(insn, 0)
                if len(insn.operands) >= 2 and insn.operands[1].type == ARM64_OP_IMM:
                    set_reg(dst, insn.operands[1].imm)
                else:
                    src = reg_name(insn, 1)
                    set_reg(dst, get_reg(src))
                pc = nxt
                continue
            if m == "movk":
                dst = reg_name(insn, 0)
                imm = imm_value(insn, 1)
                shift = 0
                sm = re.search(r"lsl\s+#(\d+)", insn.op_str)
                if sm:
                    shift = int(sm.group(1))
                val = get_reg(dst)
                imm16 = (imm or 0) & 0xFFFF
                mask = ~(0xFFFF << shift) & 0xFFFFFFFFFFFFFFFF
                set_reg(dst, (val & mask) | (imm16 << shift))
                pc = nxt
                continue
            if m == "adrp":
                dst = reg_name(insn, 0)
                imm = imm_value(insn, 1)
                if imm is None:
                    return False
                set_reg(dst, imm)
                pc = nxt
                continue
            if m in ("add", "sub"):
                dst = reg_name(insn, 0)
                src = reg_name(insn, 1)
                if len(insn.operands) >= 3 and insn.operands[2].type == ARM64_OP_IMM:
                    rhs = imm_value(insn, 2) or 0
                else:
                    rhs = get_reg(reg_name(insn, 2))
                lhs = get_reg(src)
                val = lhs + rhs if m == "add" else lhs - rhs
                set_reg(dst, val)
                pc = nxt
                continue
            if m == "ror":
                dst = reg_name(insn, 0)
                src = reg_name(insn, 1)
                sh = imm_value(insn, 2) or 0
                v = get_reg(src) & 0xFFFFFFFFFFFFFFFF
                sh &= 63
                set_reg(dst, (v >> sh) | ((v << ((64 - sh) & 63)) & 0xFFFFFFFFFFFFFFFF))
                pc = nxt
                continue
            if m == "cmp":
                a_op, b_op = insn.operands[0], insn.operands[1]
                if a_op.type == ARM64_OP_REG:
                    a = get_reg(reg_name(insn, 0))
                else:
                    a = a_op.imm & 0xFFFFFFFFFFFFFFFF
                if b_op.type == ARM64_OP_REG:
                    b = get_reg(reg_name(insn, 1))
                else:
                    b = b_op.imm & 0xFFFFFFFFFFFFFFFF
                cmp_a, cmp_b = a, b
                res = (a - b) & 0xFFFFFFFFFFFFFFFF
                flags_n = (res >> 63) & 1
                flags_z = 1 if res == 0 else 0
                pc = nxt
                continue
            return False
        return False


class ModuleElf:
    def __init__(self, path: pathlib.Path):
        self.path = path
        self._f = open(path, "rb")
        self.elf = ELFFile(self._f)
        if self.elf["e_machine"] != "EM_AARCH64":
            raise ValueError(f"unsupported ELF machine: {self.elf['e_machine']}")
        self.symtab = self.elf.get_section_by_name(".symtab")
        if self.symtab is None:
            raise ValueError("module has no .symtab")
        self.sections = list(self.elf.iter_sections())
        self.section_index = {s.name: i for i, s in enumerate(self.sections)}
        self.text = self.elf.get_section_by_name(".text")
        self.text_data = self.text.data()
        self.text_addr = self.text["sh_addr"]
        self.text_size = self.text["sh_size"]
        self.text_index = self.section_index[".text"]
        self.md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        self.md.detail = True
        self.symbols_by_name: dict[str, list] = {}
        self.func_ranges: list[tuple[int, int, str]] = []
        self.addr_to_symbols: dict[int, list[str]] = {}
        self.all_symbols_at_addr: dict[int, list[tuple[str, str]]] = {}
        self.cfi_jt_addrs: set[int] = set()
        for sym in self.symtab.iter_symbols():
            name = sym.name
            if not name:
                continue
            self.symbols_by_name.setdefault(name, []).append(sym)
            self.all_symbols_at_addr.setdefault(int(sym["st_value"]), []).append((name, sym["st_info"]["type"]))
            if name.endswith(".cfi_jt"):
                self.cfi_jt_addrs.add(int(sym["st_value"]))
            if sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"]:
                start = int(sym["st_value"])
                end = start + int(sym["st_size"])
                if start >= self.text_addr and end <= self.text_addr + self.text_size:
                    self.func_ranges.append((start, end, name))
                    self.addr_to_symbols.setdefault(start, []).append(name)
        self.func_ranges.sort()
        # Disassemble each function independently.  Whole-.text linear disassembly
        # stops at data/alternatives gaps (e.g. KCFI traps) and silently misses
        # every function after the first invalid word.
        insns = []
        seen_starts = set()
        for start, end, _name in self.func_ranges:
            if (start, end) in seen_starts:
                continue
            seen_starts.add((start, end))
            rel = start - self.text_addr
            chunk = self.text_data[rel:rel + (end - start)]
            insns.extend(self.md.disasm(chunk, start))
        insns.sort(key=lambda i: i.address)
        self.insns = insns
        self.insn_by_addr = {i.address: i for i in self.insns}
        self.insn_index = {i.address: idx for idx, i in enumerate(self.insns)}
        self._relocs = None

    def close(self):
        self._f.close()

    def relocations(self):
        if self._relocs is not None:
            return self._relocs
        relocs = []
        for sec in self.sections:
            if not sec.name.startswith(".rela"):
                continue
            for r in sec.iter_relocations():
                sym = self.symtab.get_symbol(r["r_info_sym"])
                relocs.append((sec.name, r["r_offset"], r["r_info_type"], sym, r["r_addend"]))
        self._relocs = relocs
        return relocs

    def relocation_at(self, addr: int):
        for item in self.relocations():
            # only instruction relocs are at text addresses; offsets are relative to section base
            if item[1] == addr:
                yield item

    def relocation_at_text(self, addr: int):
        for sec_name, off, rtype, sym, addend in self.relocations():
            # Instruction relocations live in .rela.text / .rela.text.<func> for .text.
            if not sec_name.startswith(".rela.text"):
                continue
            if off == addr and rtype in (275, 277, 282, 283):
                yield sec_name, rtype, sym, addend

    def function_for(self, addr: int):
        # linear lookup; function count is moderate
        lo, hi = 0, len(self.func_ranges)
        while lo < hi:
            mid = (lo + hi) // 2
            if self.func_ranges[mid][0] <= addr:
                lo = mid + 1
            else:
                hi = mid
        for idx in range(lo - 1, max(-1, lo - 5), -1):
            start, end, name = self.func_ranges[idx]
            if start <= addr < end:
                return start, end, name
        return None

    def symbol_at(self, addr: int):
        names = self.addr_to_symbols.get(addr)
        if names:
            return names[0]
        for sym in self.symtab.iter_symbols():
            if int(sym["st_value"]) == addr and sym.name:
                return sym.name
        return None

    def read_module_data(self, addr: int, size: int):
        # ET_REL module sections all have sh_addr 0, so addresses are section offsets.
        for sec in self.sections:
            if not (sec["sh_flags"] & 0x2) or sec["sh_type"] == "SHT_NOBITS":  # SHF_ALLOC
                continue
            if sec.name.startswith(".rela"):
                continue
            if 0 <= addr and addr + size <= sec["sh_size"]:
                # Prefer section with matching runtime semantics; try .text if in text.
                if sec.name == ".text":
                    continue
        # text first for code addresses
        if self.text_addr <= addr and addr + size <= self.text_addr + self.text_size:
            off = addr - self.text_addr
            return self.text_data[off : off + size]
        for sec in self.sections:
            if sec.name.startswith(".rela") or sec["sh_type"] == "SHT_NOBITS":
                continue
            if not sec.name.startswith((".rodata", ".data", ".init", ".text")):
                continue
            if 0 <= addr and addr + size <= sec["sh_size"]:
                return sec.data()[addr : addr + size]
        return None

    def read_cstring_at_reloc(self, sym, addend: int):
        """Resolve a relocation to a module string and return its text, if any."""
        shndx = sym["st_shndx"]
        try:
            sec = self.sections[shndx]
        except Exception:
            return None
        if sec["sh_type"] == "SHT_NOBITS":
            return None
        try:
            data = sec.data()
        except Exception:
            return None
        off = addend
        if sym.name and sym["st_value"]:
            off = int(sym["st_value"]) + addend
        if not (0 <= off < len(data)):
            return None
        end = data.find(b"\0", off, min(len(data), off + 256))
        if end < 0:
            return None
        raw = data[off:end]
        if len(raw) < 2 or len(raw) > 200:
            return None
        try:
            text = raw.decode("ascii")
        except UnicodeDecodeError:
            return None
        if not re.match(r"^[A-Za-z_][A-Za-z0-9_.]*$", text):
            return None
        return text

    def reloc_address_pair(self, xreg: str, idx: int):
        """If instruction at idx is part of adrp/add or adrp/ldr pair targeting xreg,
        return (target_addr, symbol_name_or_none, relocation_section_name, relocation_addend)
        following relocations if available.  Also supports 'adrp xD; add xD,xD,#imm'."""
        insn = self.insns[idx]
        if insn.address == self.text_addr and idx == 0:
            return None
        # Handle add/ldr that consumes previous adrp page in same reg or another reg.
        if insn.mnemonic in ("add", "ldr", "ldrb", "ldrh", "ldrsw"):
            base_reg = reg_base(reg_name(insn, 1)) if len(insn.operands) > 1 else None
            if base_reg is None:
                return None
            # find previous adrp writing base_reg
            j = idx - 1
            while j >= 0 and idx - j <= 12:
                prev = self.insns[j]
                if is_write_to(prev, base_reg):
                    if prev.mnemonic == "adrp":
                        page = imm_value(prev, 1) or 0
                        add = 0
                        if insn.mnemonic == "add" and len(insn.operands) >= 3 and insn.operands[2].type == ARM64_OP_IMM:
                            add = imm_value(insn, 2) or 0
                        elif insn.mnemonic == "ldr":
                            add = imm_value(insn, 2) or 0
                        target = (page + add) & 0xFFFFFFFFFFFFFFFF
                        # Relocations on add/ldr give section/addend; adrp reloc gives page symbol.
                        rel_add = list(self.relocation_at_text(insn.address))
                        rel_adrp = list(self.relocation_at_text(prev.address))
                        rels = rel_add + rel_adrp
                        if rel_add:
                            # ADD_ABS_LO12_NC gives exact section offset relative to page.
                            addend = rel_add[0][3]
                            # Recompute page base from symbol if adrp relocation exists.
                            if rel_adrp:
                                sym0 = rel_adrp[0][2]
                                # adrp relocation addend is page-high; combine via actual capstone page
                                pass
                            target = (page + (addend & 0xFFF)) & 0xFFFFFFFFFFFFFFFF
                            # Capstone already applied lo12 in 'add'; but use relocation for exactness
                        sym_name = None
                        if rel_adrp:
                            sym_name = rel_adrp[0][2].name or None
                        return target, sym_name, rels
                    break
                j -= 1
        return None


# ---------------------------------------------------------------------------
# Provenance tracking for register values inside a function

@dataclass
class Prov:
    kind: str  # unknown, static_addr, resolver_call, load, imm
    value: int | None = None
    call_symbol: str | None = None
    call_addr: int | None = None
    string: str | None = None
    static_addr: int | None = None
    reloc: tuple | None = None
    note: str | None = None


def find_call_before(insns, idx):
    """Nearest preceding bl call instruction."""
    for j in range(idx - 1, max(-1, idx - 80), -1):
        if insns[j].mnemonic == "bl":
            return j
    return None


def string_arg_before(elf: ModuleElf, func_start: int, call_addr: int) -> str | None:
    """Try to resolve x0 passed to a call as a string in module .rodata."""
    idx = elf.insn_index.get(call_addr)
    if idx is None:
        return None
    for j in range(idx - 1, max(-1, idx - 24), -1):
        insn = elf.insns[j]
        if insn.address < func_start:
            break
        if insn.mnemonic == "bl":
            break
        if not is_write_to(insn, "x0"):
            continue
        if insn.mnemonic in ("add", "ldr", "ldrb", "ldrh"):
            pair = elf.reloc_address_pair("x0", j)
            if pair:
                taddr, sym_name, rels = pair
                if rels:
                    # Prefer exact add/ldr relocation if available (type 277/...).
                    chosen = None
                    for sec_name, rtype, sym, addend in rels:
                        if rtype in (277, 258, 259, 260, 311, 312):
                            chosen = (sym, addend)
                            break
                    if chosen is None:
                        sec_name, rtype, sym, addend = rels[0]
                        chosen = (sym, addend)
                    text = elf.read_cstring_at_reloc(*chosen)
                    if text:
                        return text
        return None
    return None


def trace_reg(elf: ModuleElf, func_start: int, addr: int, reg: str, depth: int = 0) -> Prov:
    if depth > 8:
        return Prov("unknown")
    insns = elf.insns
    idx = elf.insn_index.get(addr)
    if idx is None:
        return Prov("unknown")
    target = reg_base(reg)
    # Walk backwards for the most recent write to target.
    j = idx - 1
    while j >= 0 and insns[j].address >= func_start:
        insn = insns[j]
        if insn.mnemonic == "bl" and target == "x0":
            # BL returns its result in x0.
            called = None
            for sec_name, off, rtype, sym, addend in elf.relocations():
                if sec_name.startswith(".rela.text") and off == insn.address and rtype in (283, 282):
                    called = sym.name or None
                    break
            if called and LEGACY_RESOLVER_RE.search(called):
                return Prov(
                    "resolver_call",
                    call_symbol=called,
                    call_addr=insn.address,
                    string=string_arg_before(elf, func_start, insn.address),
                )
            return Prov("load", note=called or "call-result")
        if is_write_to(insn, target):
            m = insn.mnemonic
            if m in ("mov", "movz"):
                if len(insn.operands) >= 2 and insn.operands[1].type == ARM64_OP_IMM:
                    return Prov("imm", value=insn.operands[1].imm)
                src = reg_name(insn, 1)
                if src:
                    return trace_reg(elf, func_start, insn.address, src, depth + 1)
                return Prov("unknown")
            if m in ("adrp",):
                # look ahead for add/ldr consuming this reg
                if j + 1 < len(insns) and insns[j + 1].address < func_start + 0x100000:
                    nxt = insns[j + 1]
                    target_pair = elf.reloc_address_pair(target, j + 1)
                    if target_pair:
                        taddr, sym_name, rels = target_pair
                        return Prov("static_addr", static_addr=taddr, reloc=rels, note=sym_name)
                page = imm_value(insn, 1) or 0
                rels = list(elf.relocation_at_text(insn.address))
                return Prov("static_addr", static_addr=page, reloc=rels)
            if m in ("add", "sub", "orr", "and") and not (m == "add" and len(insn.operands) >= 3 and insn.operands[2].type == ARM64_OP_REG):
                # adrp/add pair or small immediate arithmetic; try static pair first
                pair = elf.reloc_address_pair(target, j)
                if pair:
                    taddr, sym_name, rels = pair
                    return Prov("static_addr", static_addr=taddr, reloc=rels, note=sym_name)
                src = reg_name(insn, 1)
                if src:
                    return trace_reg(elf, func_start, insn.address, src, depth + 1)
                return Prov("unknown")
            if m == "ldr":
                # Base could be a static global / GOT; report load with optional address.
                pair = elf.reloc_address_pair(target, j)
                if pair:
                    taddr, sym_name, rels = pair
                    # If reading from a global slot, target is unknown at compile time.
                    return Prov("load", static_addr=taddr, reloc=rels, note=sym_name)
                return Prov("load")
            if m in ("movk",):
                # Typeid construction handled separately; not a pointer.
                return Prov("unknown")
            return Prov("unknown")
        j -= 1
    return Prov("unknown")


def handle_legacy(elf: ModuleElf, meta: dict, symbols: dict, report: Report, emulator: LegacyCfiCheck | None):
    # instrumentation presence
    has_slowpath = any(n.startswith("__cfi_slowpath") for n in elf.symbols_by_name)
    if not has_slowpath:
        report.fail("legacy_no_slowpath", "KMI 为 legacy shadow CFI，但模块未导入/引用 __cfi_slowpath*，可能未按 CFI 编译")
        return

    checked = 0
    runtime_targets = []
    for sec_name, off, rtype, sym, addend in elf.relocations():
        if rtype != 283 or not sym.name.startswith("__cfi_slowpath"):
            continue
        call_addr = off
        fn = elf.function_for(call_addr)
        if not fn:
            continue
        func_start, func_end, func_name = fn
        idx = elf.insn_index.get(call_addr)
        if idx is None:
            continue
        # x1 holds target; find its provenance.
        p = trace_reg(elf, func_start, call_addr, "x1")
        typeid = extract_typeid_before(elf, func_start, call_addr)
        checked += 1
        if p.kind == "resolver_call" or (p.kind == "static_addr" and p.note and LEGACY_RESOLVER_RE.search(p.note)):
            target_name = p.string
            if target_name and target_name in symbols:
                cand = symbols[target_name]
                # pick text symbol
                cand = [c for c in cand if c[1] in "TtWw"] or cand
                target_addr = cand[0][0]
                if emulator and typeid is not None:
                    ok = emulator.check(typeid, target_addr)
                    if not ok:
                        report.fail(
                            "legacy_raw_kallsyms_call",
                            f"{func_name} @0x{call_addr:x} 将 kallsyms/运行时解析得到的 {target_name} 原始地址 "
                            f"0x{target_addr:x} 传入受 CFI 检查的间接调用；KMI 的 __cfi_check(typeid=0x{typeid:x}, target) 返回失败，"
                            "严格 CFI 下会走 CFI failure panic",
                            function=func_name, call_address=f"0x{call_addr:x}", target=target_name,
                            target_address=f"0x{target_addr:x}", typeid=f"0x{typeid:x}",
                        )
                    else:
                        report.info(
                            "legacy_kallsyms_checked",
                            f"{func_name} @0x{call_addr:x} 的 {target_name} 地址通过 KMI __cfi_check 校验",
                        )
                else:
                    report.fail(
                        "legacy_raw_kallsyms_call",
                        f"{func_name} @0x{call_addr:x} 从 kallsyms/运行时解析取得 {target_name or '未知符号'} 原始地址后直接进行受 CFI 检查的间接调用；"
                        "无法证明该原始地址在 __cfi_jt 中",
                        function=func_name, call_address=f"0x{call_addr:x}", target=target_name or "?",
                    )
            else:
                report.fail(
                    "legacy_raw_kallsyms_call",
                    f"{func_name} @0x{call_addr:x} 的 CFI 间接调用目标寄存器来自运行时符号解析"
                    f"({p.call_symbol or p.note or 'kallsyms/resolver'})"
                    f"{'，符号 ' + target_name if target_name else ''} 原始地址不保证是合法 CFI 跳板",
                    function=func_name, call_address=f"0x{call_addr:x}", target=p.string or "",
                )
        elif p.kind == "static_addr":
            taddr = p.static_addr or 0
            name = elf.symbol_at(taddr) if taddr else None
            report.info("legacy_static_target", f"{func_name} @0x{call_addr:x} 目标静态可见: {name or hex(taddr)}")
        elif p.kind == "load":
            runtime_targets.append((func_name, call_addr))
    report.info("legacy_slowpath_sites", f"共扫描 {checked} 个 __cfi_slowpath* 调用点")
    if runtime_targets:
        examples = ", ".join(f"{n}@0x{a:x}" for n, a in runtime_targets[:4])
        report.warn(
            "legacy_runtime_target",
            f"{len(runtime_targets)} 个 CFI 间接调用通过结构体/全局指针运行时取得目标（如 {examples}）；"
            "离线无法证明其类型，需靠源码审查与真机/模拟验证覆盖",
            count=len(runtime_targets),
        )


def extract_typeid_before(elf: ModuleElf, func_start: int, call_addr: int) -> int | None:
    """Best-effort extract x0 typeid built with mov/movk before a call."""
    idx = elf.insn_index.get(call_addr)
    if idx is None:
        return None
    val = None
    for j in range(idx - 1, max(-1, idx - 30), -1):
        insn = elf.insns[j]
        if insn.address < func_start:
            break
        if not is_write_to(insn, "x0"):
            continue
        if insn.mnemonic == "mov" and len(insn.operands) >= 2 and insn.operands[1].type == ARM64_OP_IMM:
            imm = insn.operands[1].imm & 0xFFFFFFFFFFFFFFFF
            if val is None:
                val = imm
            else:
                # mov low bits; preserve higher bits already collected
                val = (val & ~0xFFFF) | (imm & 0xFFFF)
                if imm > 0xFFFF:
                    val = imm
            break
        if insn.mnemonic == "movk":
            imm = imm_value(insn, 1) or 0
            sm = re.search(r"lsl\s+#(\d+)", insn.op_str)
            shift = int(sm.group(1)) if sm else 0
            if val is None:
                val = 0
            val = (val & ~(0xFFFF << shift)) | ((imm & 0xFFFF) << shift)
            continue
        # Any other write to x0 (e.g. mov x0, x19) invalidates typeid collection.
        break
    return val


def handle_kcfi(elf: ModuleElf, meta: dict, symbols: dict, report: Report):
    if not any(n.startswith("__kcfi_typeid_") for n in elf.symbols_by_name):
        report.fail("kcfi_no_typeids", "KMI 为 KCFI，但模块没有 __kcfi_typeid_* 符号，可能未按 KCFI 编译")
    checked_sites = 0
    checked_static = 0
    checked_kallsyms = 0
    for idx, insn in enumerate(elf.insns):
        if insn.mnemonic != "blr":
            continue
        fn = elf.function_for(insn.address)
        if not fn:
            continue
        func_start, func_end, func_name = fn
        # Detect KCFI check prefix in the preceding instructions.
        window = elf.insns[max(0, idx - 8):idx]
        brk_idx = None
        for k in range(len(window) - 1, -1, -1):
            if window[k].mnemonic == "brk":
                brk_idx = k
                break
        if brk_idx is None:
            continue
        # Expect form: ldur w16,[xT,#-4]; movk w17,...; movk w17,...; cmp w16,w17; b.eq; brk #0x8228; blr xT
        hash_val = None
        for k, wi in enumerate(window[:brk_idx + 1]):
            if wi.mnemonic == "movk" and reg_name(wi, 0) in ("w17", "x17"):
                imm = imm_value(wi, 1) or 0
                sm = re.search(r"lsl\s+#(\d+)", wi.op_str)
                shift = int(sm.group(1)) if sm else 0
                if hash_val is None:
                    hash_val = 0
                hash_val = (hash_val & ~(0xFFFF << shift)) | ((imm & 0xFFFF) << shift)
        if hash_val is None:
            continue
        checked_sites += 1
        target_reg = reg_base(reg_name(insn, 0))
        if not target_reg:
            continue
        p = trace_reg(elf, func_start, insn.address, target_reg)
        expected_bytes = struct.pack("<I", hash_val & 0xFFFFFFFF).hex()
        if p.kind == "static_addr" and p.static_addr is not None:
            taddr = p.static_addr
            checked_static += 1
            # module text target: verify KCFI hash prefix at target-4
            raw = elf.text_data[max(0, taddr - 4): taddr]
            if taddr >= 4 and len(raw) == 4:
                got = raw.hex()
                if got != expected_bytes:
                    report.fail(
                        "kcfi_static_mismatch",
                        f"{func_name} @0x{insn.address:x} 的 KCFI 目标 0x{taddr:x} 类型哈希不匹配："
                        f"调用点期望 {expected_bytes}，目标实际 {got}",
                        function=func_name, call_address=f"0x{insn.address:x}",
                        target=f"0x{taddr:x}", expected=expected_bytes, actual=got,
                    )
            else:
                report.warn("kcfi_static_no_prefix", f"{func_name} @0x{insn.address:x} 静态目标 0x{taddr:x} 缺少 -4 处类型哈希前缀")
        elif p.kind == "resolver_call":
            target_name = p.string
            if target_name:
                checked_kallsyms += 1
                cands = symbols.get(target_name, [])
                typed = [c for c in cands if c[1] in "TtWw" and c[2] != "--------"]
                if typed:
                    got = typed[0][2]
                    if got != expected_bytes:
                        report.fail(
                            "kcfi_kallsyms_mismatch",
                            f"{func_name} @0x{insn.address:x} 通过运行时解析调用 {target_name}，"
                            f"调用点类型哈希 {expected_bytes} 与 vmlinux 实际 {got} 不匹配",
                            function=func_name, call_address=f"0x{insn.address:x}",
                            target=target_name, expected=expected_bytes, actual=got,
                        )
                else:
                    # If symbol is in System.map as text but has no hash prefix, target cannot pass KCFI.
                    text_cands = [c for c in cands if c[1] in "TtWw"]
                    if text_cands:
                        report.fail(
                            "kcfi_kallsyms_no_typeid",
                            f"{func_name} @0x{insn.address:x} 运行时解析调用的 {target_name} 在 vmlinux 中缺少 KCFI 类型哈希前缀",
                            function=func_name, call_address=f"0x{insn.address:x}", target=target_name,
                        )
                    else:
                        report.warn(
                            "kcfi_kallsyms_unknown_symbol",
                            f"{func_name} @0x{insn.address:x} 运行时解析的符号 {target_name} 不在 System.map 文本符号中",
                        )
            else:
                report.warn(
                    "kcfi_runtime_resolver",
                    f"{func_name} @0x{insn.address:x} 的 KCFI 间接调用目标来自运行时解析({p.call_symbol or 'resolver'})，未能提取目标符号名",
                )
        elif p.kind == "load":
            # Runtime pointer loaded from struct/global; cannot resolve offline.
            pass
    report.info(
        "kcfi_sites",
        f"共扫描 {checked_sites} 个 KCFI 间接调用点（静态模块目标 {checked_static}，运行时解析符号 {checked_kallsyms}）",
    )


def check_legacy_relocations(elf: ModuleElf, report: Report):
    ti = elf.text_index
    metadata_prefixes = (
        ".rela.gnu.linkonce",
        ".rela__versions",
        ".rela__param",
        ".rela.modinfo",
        ".rela__ksymtab",
        ".rela__kstrtab",
        ".rela__bug_table",
    )
    bad = []
    seen = set()
    for sec_name, off, rtype, sym, addend in elf.relocations():
        if rtype not in (257, 258):  # ABS64 / ABS32
            continue
        if sec_name.startswith(metadata_prefixes) or sec_name.startswith(".rela.text"):
            continue
        target = None
        label = None
        if sym.name:
            if sym["st_shndx"] == ti or sym["st_info"]["type"] == "STT_FUNC":
                target = int(sym["st_value"]) + int(addend)
                label = sym.name
        elif sym["st_shndx"] == ti:
            target = int(addend)
        if target is None or not (elf.text_addr <= target < elf.text_addr + elf.text_size):
            continue
        # Build candidate names from exact symbol and relocation symbol.
        names = [n for n, _ in elf.all_symbols_at_addr.get(target, [])]
        if label and label not in names:
            names.insert(0, label)
        if not names:
            continue
        if any(
            n.endswith(".cfi_jt")
            or n.startswith("__typeid_")
            or "gate_template_" in n
            or n == "init_module"
            for n in names
        ):
            continue
        # Only flag real function symbols (not section labels / data symbols).
        func_names = []
        for n in names:
            syms = elf.symbols_by_name.get(n, [])
            if any(s["st_info"]["type"] == "STT_FUNC" for s in syms):
                func_names.append(n)
        if not func_names:
            continue
        tag = (sec_name, target, tuple(func_names))
        if tag in seen:
            continue
        seen.add(tag)
        bad.append((sec_name, hex(target), ",".join(func_names[:2]), sym.name or "(section)", hex(addend)))
    if bad:
        report.fail(
            "legacy_non_cfi_jt_pointer",
            f"发现 {len(bad)} 个数据重定位指向模块原始函数地址而非编译器生成的 .cfi_jt 跳板；"
            f"严格 legacy CFI 下内核会拒绝这些回调。示例: {bad[:4]}",
            count=len(bad), examples=[list(map(str, b)) for b in bad[:10]],
        )

def detect_permanent_gates(elf: ModuleElf, meta: dict, report: Report):
    gate_syms = sorted(
        n for n in elf.symbols_by_name
        if "gate_template_" in n
        or n in ("ksu_permanent_gate_code", "ksu_permanent_gate_create",
                 "ksu_permanent_gate_wrap_callback", "ksu_permanent_gate_wrap_callback_raw",
                 "ksu_permanent_gate_validate_orig")
    )
    if not gate_syms:
        return
    if not meta.get("cfi_enforced", True):
        report.warn("permanent_gate_not_enforced", f"检测到永久 Gate 符号 {gate_syms[:4]}，但该 KMI 未强制 CFI")
        return
    mode = meta.get("cfi_mode")
    if mode == "legacy":
        why = (
            "legacy shadow CFI 的 __cfi_check()/find_check_fn() 只接受模块 core_layout 页、"
            "is_kernel_text 或 __module_address 能解析的地址；module_alloc() 裸 Gate 页不在 CFI shadow/模块布局内，"
            "内核通过 kretprobe/sys_call_table/tracepoint/fops 等 CFI 间接调用点进入时必然 CFI failure panic。"
            "另外 ksu_permanent_gate_validate_orig 自身用 kallsyms 裸地址调用 is_module_text_address 也未包 __nocfi。"
        )
    else:
        why = (
            "KCFI 调用点在 target-4 读取 4 字节类型哈希；module_alloc() 裸 Gate 页没有编译器生成的 KCFI 类型哈希前缀，"
            "内核 CFI 间接调用点进入 Gate 时会触发 brk #0x8228 (CFI failure)。"
        )
    report.fail(
        "permanent_gate_cfi_incompatible",
        f"模块包含永久 Gate 实现（{', '.join(gate_syms[:6])}{' 等' if len(gate_syms) > 6 else ''}）。{why}",
        symbols=gate_syms[:20], cfi_mode=mode,
    )


def main() -> int:
    ap = argparse.ArgumentParser(description="Offline CFI checker for LumenSU kernel modules")
    ap.add_argument("--kmi", required=True, help="e.g. android12-5.10")
    ap.add_argument("--ko", required=True, type=pathlib.Path)
    ap.add_argument("--data-dir", type=pathlib.Path, default=DEFAULT_DATA_DIR)
    ap.add_argument("--json", type=pathlib.Path, help="write machine-readable result JSON")
    args = ap.parse_args()

    meta_dir = args.data_dir / args.kmi
    meta_path = meta_dir / "meta.json"
    if not meta_path.is_file():
        print(f"[cfi-check] ERROR: missing metadata for KMI {args.kmi}: {meta_path}", file=sys.stderr)
        return 2
    meta = json.loads(meta_path.read_text())
    if meta.get("kmi") != args.kmi:
        print(f"[cfi-check] ERROR: metadata kmi mismatch: {meta.get('kmi')} != {args.kmi}", file=sys.stderr)
        return 2

    try:
        symbols_data = read_resource(meta_dir, meta, "symbols")
        symbols = load_symbols(symbols_data)
    except Exception as e:
        print(f"[cfi-check] ERROR: cannot load symbols resource: {e}", file=sys.stderr)
        return 2

    report = Report(args.kmi, args.ko)
    report.info("meta", f"mode={meta.get('cfi_mode')} enforced={meta.get('cfi_enforced')}")

    elf = None
    try:
        elf = ModuleElf(args.ko)
    except Exception as e:
        report.fail("elf_parse", f"无法解析模块 ELF: {e}")
        report.print()
        return 1

    try:
        if meta.get("cfi_mode") == "none":
            report.warn("no_cfi", "该 KMI metadata 显示未启用 CFI，跳过 CFI 检查")
        else:
            detect_permanent_gates(elf, meta, report)
            if meta.get("cfi_mode") == "legacy":
                emulator = None
                try:
                    check_code = read_resource(meta_dir, meta, "cfi_check")
                    base = int(meta["__cfi_check_addr"], 16)
                    emulator = LegacyCfiCheck(check_code, base)
                except Exception as e:
                    report.fail("legacy_cfi_check_resource", f"无法加载/解析 KMI __cfi_check 资源: {e}")
                handle_legacy(elf, meta, symbols, report, emulator)
                check_legacy_relocations(elf, report)
            elif meta.get("cfi_mode") == "kcfi":
                handle_kcfi(elf, meta, symbols, report)
            else:
                report.fail("unknown_cfi_mode", f"未知 CFI 模式: {meta.get('cfi_mode')}")
    finally:
        elf.close()

    report.print()
    if args.json:
        result = {
            "kmi": args.kmi,
            "ko": str(args.ko),
            "cfi_mode": meta.get("cfi_mode"),
            "cfi_enforced": meta.get("cfi_enforced"),
            "status": "FAIL" if report.failures() else "PASS",
            "issues": [
                {"level": i.level, "code": i.code, "message": i.message, "details": i.details}
                for i in report.issues if i.level != "INFO"
            ],
        }
        args.json.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n")
    return 1 if report.failures() else 0


if __name__ == "__main__":
    raise SystemExit(main())