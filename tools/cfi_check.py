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

Exit status: 0 = complete PASS, 1 = FAIL, 3 = INCOMPLETE (warnings/unresolved),
2 = ERROR (invalid arguments/data/tools).  CI must require exit 0 and JSON status PASS.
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
from capstone.arm64 import ARM64_OP_IMM, ARM64_OP_MEM, ARM64_OP_REG
from capstone.arm64_const import (
    ARM64_EXT_INVALID,
    ARM64_EXT_SXTW,
    ARM64_EXT_SXTX,
    ARM64_EXT_UXTW,
    ARM64_EXT_UXTX,
)
from elftools.elf.elffile import ELFFile


DEFAULT_DATA_DIR = pathlib.Path(__file__).resolve().parent / "cfi-data"
LEGACY_RESOLVER_RE = re.compile(
    r"(kallsyms|find_kernel_symbol|find_symbol|resolve_symbol|lookup_symbol|sukisu_.*symbol|ksu_.*symbol|kallsyms_lookup_name)",
    re.I,
)

# Legacy CFI emulator result (not the same as Report status):
# PASS   - the emulated check reached a ret (valid CFI target)
# FAIL   - the emulated check reached the failure path (bl slowpath / failure handler)
# UNKNOWN- unsupported/indeterminate instruction or condition; caller must not treat as PASS
CFI_PASS = "PASS"
CFI_FAIL = "FAIL"
CFI_UNKNOWN = "UNKNOWN"


@dataclass(frozen=True)
class RawLeafSpec:
    """Explicit whitelist entry for a minimal CFI-exempt raw leaf."""

    symbol: str
    expected_arg_reg: str | None = None
    required_reloc_symbols: tuple[str, ...] = ()
    max_size: int = 96


# Exact symbols only.  Do not add prefixes, wildcards, or business callbacks here.
RAW_LEAF_SPECS = (
    RawLeafSpec("ksu_raw_call_orig_show", expected_arg_reg="x2", max_size=64),
    RawLeafSpec("ksu_raw_call_orig_open", expected_arg_reg="x2", max_size=64),
    RawLeafSpec(
        "ksu_raw_call_orig_syscall",
        required_reloc_symbols=("ksu_syscall_table",),
        max_size=96,
    ),
)


@dataclass
class Issue:
    level: str  # FAIL / WARN / INFO
    code: str
    message: str
    details: dict = field(default_factory=dict)


class Report:
    """Result aggregation: only zero FAIL + zero WARN is a complete PASS.

    WARN means the checker could not prove the property (runtime target,
    unsupported instruction/condition, unchecked site, zero sites, ...).
    Such a result is INCOMPLETE and CI must not accept it as PASS.
    """

    def __init__(self, kmi: str, ko: pathlib.Path):
        self.kmi = kmi
        self.ko = ko
        self.issues: list[Issue] = []

    def fail(self, code: str, message: str, **details):
        self.issues.append(Issue("FAIL", code, message, details))

    def warn(self, code: str, message: str, **details):
        self.issues.append(Issue("WARN", code, message, details))

    def incomplete(self, code: str, message: str, **details):
        self.issues.append(Issue("WARN", code, message, details))

    def info(self, code: str, message: str, **details):
        self.issues.append(Issue("INFO", code, message, details))

    def failures(self):
        return [x for x in self.issues if x.level == "FAIL"]

    def warnings(self):
        return [x for x in self.issues if x.level == "WARN"]

    def status(self) -> str:
        if self.failures():
            return "FAIL"
        if self.warnings():
            return "INCOMPLETE"
        return "PASS"

    def print(self):
        fails = self.failures()
        warns = self.warnings()
        print(f"[cfi-check] KMI={self.kmi} ko={self.ko}")
        for issue in self.issues:
            print(f"[{issue.level}] {issue.code}: {issue.message}")
        status = self.status()
        if status == "FAIL":
            print(f"[cfi-check] RESULT: FAIL ({len(fails)} failure(s), {len(warns)} warning(s))")
        elif status == "INCOMPLETE":
            print(f"[cfi-check] RESULT: INCOMPLETE ({len(warns)} unresolved warning(s))")
        else:
            print("[cfi-check] RESULT: PASS")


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


def ldr_base_disp(insn):
    """Return (base_reg_name, displacement) for an ARM64 load/store MEM operand."""
    if len(insn.operands) < 2:
        return None
    op = insn.operands[1]
    if op.type != ARM64_OP_MEM:
        return None
    base = insn.reg_name(op.mem.base) if op.mem.base else None
    return base, op.mem.disp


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


def written_gp_regs(insn) -> set[str]:
    """Return x-register names written by an instruction (best effort)."""
    m = insn.mnemonic
    if m in ("cmp", "cmn", "tst", "b", "b.eq", "b.ne", "b.le", "b.gt", "b.ge", "b.lt",
             "b.lo", "b.ls", "b.hi", "b.hs", "cbz", "cbnz", "tbz", "tbnz", "str", "stp",
             "stur", "sturb", "sturh", "stp", "ret", "br", "blr", "bl", "bti", "paciasp",
             "autiasp", "nop", "brk") or m.startswith("b."):
        return set()
    regs = set()
    indices = (0, 1) if m in ("ldp", "ldnp") else (0,)
    for idx in indices:
        r = reg_base(reg_name(insn, idx))
        if r and re.match(r"^x(?:[0-9]|[12][0-9]|30)$", r):
            regs.add(r)
    return regs


def mem_slot(insn, op_idx: int):
    """Return (base_reg, disp) for a memory operand, or None."""
    if op_idx >= len(insn.operands):
        return None
    op = insn.operands[op_idx]
    if op.type != ARM64_OP_MEM or not op.mem.base:
        return None
    base = reg_base(insn.reg_name(op.mem.base))
    if not base:
        return None
    return base, int(op.mem.disp)


def legacy_spill_slots(elf: ModuleElf, func_start: int, before_idx: int, target_reg: str) -> set[tuple[str, int]]:
    """Find stack slots whose nearest pre-call write stored target_reg."""
    slots: set[tuple[str, int]] = set()
    seen_slots: set[tuple[str, int]] = set()
    insns = elf.insns
    j = before_idx - 1
    steps = 0
    while j >= 0 and steps < 16 and insns[j].address >= func_start:
        insn = insns[j]
        if insn.mnemonic in ("bl", "blr", "br", "ret", "cbz", "cbnz", "tbz", "tbnz") or insn.mnemonic.startswith("b."):
            break
        if insn.mnemonic in ("str", "stur", "strb", "strh"):
            slot = mem_slot(insn, 1)
            if slot is not None and slot not in seen_slots:
                seen_slots.add(slot)
                if insn.mnemonic == "str" and reg_base(reg_name(insn, 0)) == target_reg:
                    slots.add(slot)
        elif insn.mnemonic in ("stp", "stnp"):
            slot = mem_slot(insn, 2)
            if slot is not None:
                base, disp = slot
                for n in (0, 1):
                    s = (base, disp + 8 * n)
                    if s in seen_slots:
                        continue
                    seen_slots.add(s)
                    if reg_base(reg_name(insn, n)) == target_reg:
                        slots.add(s)
        j -= 1
        steps += 1
    return slots


def verify_legacy_slowpath_site(elf: ModuleElf, func_start: int, func_end: int, call_addr: int):
    """Verify a legacy __cfi_slowpath* call is paired with its indirect branch.

    Returns (ok, reason, typeid, branch_addr, target_reg).  The CFI check is
    the preceding __cfi_slowpath* call; the indirect branch must consume the
    same target register (possibly preserved in a callee-saved register or
    spilled/restored around the call).  If this cannot be proven, callers stay
    INCOMPLETE instead of assuming protection.
    """
    insns = elf.insns
    idx = elf.insn_index.get(call_addr)
    if idx is None:
        return False, "call_site_not_disassembled", None, None, None
    call_insn = insns[idx]
    if call_insn.mnemonic != "bl":
        return False, f"unexpected_call_instruction:{call_insn.mnemonic}", None, None, None
    typeid = extract_typeid_before(elf, func_start, call_addr)
    if typeid is None:
        return False, "typeid_unresolved", None, None, None

    # Resolve the register passed as x1 (the __cfi_slowpath target argument).
    target_reg = "x1"
    j = idx - 1
    steps = 0
    while j >= 0 and steps < 12 and insns[j].address >= func_start:
        insn = insns[j]
        if insn.mnemonic in ("bl", "blr", "br", "ret", "cbz", "cbnz", "tbz", "tbnz") or insn.mnemonic.startswith("b."):
            break
        if "x1" in written_gp_regs(insn):
            if insn.mnemonic == "mov":
                src = reg_base(reg_name(insn, 1))
                if src and re.match(r"^x(?:[0-9]|[12][0-9]|30)$", src):
                    target_reg = src
            break
        j -= 1
        steps += 1

    spilled = legacy_spill_slots(elf, func_start, idx, target_reg)
    # Callee-saved registers survive the __cfi_slowpath call; compilers often
    # copy a caller-saved target (e.g. x8) into x19-x28 before the call and
    # restore it afterwards.
    callee_saved = {f"x{i}" for i in range(19, 29)}
    copy_source = {}
    nearest_write = set()
    j = idx - 1
    steps = 0
    while j >= 0 and steps < 12 and insns[j].address >= func_start:
        insn = insns[j]
        for reg in written_gp_regs(insn):
            if reg in callee_saved and reg not in nearest_write:
                nearest_write.add(reg)
                if insn.mnemonic == "mov":
                    src = reg_base(reg_name(insn, 1))
                    if src in ({target_reg} | callee_saved):
                        copy_source[reg] = src
        j -= 1
        steps += 1
    pre_aliases = {target_reg} & callee_saved
    changed = True
    while changed:
        changed = False
        for dst, src in copy_source.items():
            if dst not in pre_aliases and src in ({target_reg} | pre_aliases):
                pre_aliases.add(dst)
                changed = True
    aliases = set(pre_aliases)
    slot_aliases = set(spilled)
    cur = idx + 1
    steps = 0
    visited = set()
    while steps < 32:
        if cur < 0 or cur >= len(insns) or cur in visited:
            return False, "indirect_branch_not_found", typeid, None, target_reg
        visited.add(cur)
        insn = insns[cur]
        if not (func_start <= insn.address < func_end):
            return False, "branch_outside_function", typeid, None, target_reg
        m = insn.mnemonic
        if m in ("blr", "br"):
            br_reg = reg_base(reg_name(insn, 0))
            if br_reg in aliases:
                return True, "ok", typeid, insn.address, target_reg
            return False, f"branch_register_mismatch:{br_reg}", typeid, insn.address, target_reg
        if m == "b":
            tgt = imm_value(insn, 0)
            if tgt is None or tgt not in elf.insn_index:
                return False, "unresolved_direct_branch", typeid, None, target_reg
            cur = elf.insn_index[tgt]
            steps += 1
            continue
        if m in ("bl", "ret", "cbz", "cbnz", "tbz", "tbnz") or m.startswith("b."):
            return False, f"unexpected_control_flow:{m}", typeid, None, target_reg

        if m == "mov":
            dst = reg_base(reg_name(insn, 0))
            src = reg_base(reg_name(insn, 1))
            if dst:
                if src in aliases:
                    aliases.add(dst)
                else:
                    aliases.discard(dst)
        elif m in ("ldr", "ldur", "ldp", "ldnp"):
            if m in ("ldp", "ldnp"):
                dsts = [reg_base(reg_name(insn, 0)), reg_base(reg_name(insn, 1))]
                memop = insn.operands[2] if len(insn.operands) >= 3 else None
            else:
                dsts = [reg_base(reg_name(insn, 0))]
                memop = insn.operands[1] if len(insn.operands) >= 2 else None
            for n, dst in enumerate(dsts):
                if not dst:
                    continue
                loaded_alias = False
                if memop is not None and memop.type == ARM64_OP_MEM and memop.mem.base:
                    base = reg_base(insn.reg_name(memop.mem.base))
                    slot = (base, int(memop.mem.disp) + 8 * n) if base else None
                    if slot in slot_aliases:
                        loaded_alias = True
                if loaded_alias:
                    aliases.add(dst)
                else:
                    aliases.discard(dst)
        elif m in ("str", "stur", "strb", "strh"):
            src = reg_base(reg_name(insn, 0))
            memop = insn.operands[1] if len(insn.operands) >= 2 else None
            if memop is not None and memop.type == ARM64_OP_MEM and memop.mem.base:
                base = reg_base(insn.reg_name(memop.mem.base))
                if base:
                    slot = (base, int(memop.mem.disp))
                    if m == "str" and src in aliases:
                        slot_aliases.add(slot)
                    else:
                        slot_aliases.discard(slot)
        elif m in ("stp", "stnp"):
            memop = insn.operands[2] if len(insn.operands) >= 3 else None
            if memop is not None and memop.type == ARM64_OP_MEM and memop.mem.base:
                base = reg_base(insn.reg_name(memop.mem.base))
                if base:
                    disp = int(memop.mem.disp)
                    for n in (0, 1):
                        slot = (base, disp + 8 * n)
                        src = reg_base(reg_name(insn, n))
                        if src in aliases:
                            slot_aliases.add(slot)
                        else:
                            slot_aliases.discard(slot)
        else:
            if m in ("add", "sub", "mov") and reg_name(insn, 0) == "sp":
                slot_aliases.clear()
            for reg in list(aliases):
                if reg in written_gp_regs(insn):
                    aliases.discard(reg)
        cur += 1
        steps += 1
    return False, "indirect_branch_window_exceeded", typeid, None, target_reg


def _direct_branch_target(insn) -> int | None:
    """Return the absolute target of a direct ARM64 branch, if any."""
    m = insn.mnemonic
    if m == "b" or m == "bl" or m.startswith("b."):
        op_idx = 0
    elif m in ("cbz", "cbnz"):
        op_idx = 1
    elif m in ("tbz", "tbnz"):
        op_idx = 2
    else:
        return None
    if len(insn.operands) <= op_idx or insn.operands[op_idx].type != ARM64_OP_IMM:
        return None
    return imm_value(insn, op_idx)


def _cfg_successors(insn, func_start: int, func_end: int, addr_to_insn):
    """Return (successors, provable) for one instruction in a bounded function CFG.

    Control-transfer targets inside [func_start, func_end) must be decoded
    instructions. A target in that range that is not in addr_to_insn is an
    unknown internal successor and invalidates the proof. Targets outside the
    function are treated as normal exits. Unknown indirect branches are not
    modeled and return provable=False.
    """
    m = insn.mnemonic
    if m in ("ret", "brk", "hlt", "eret"):
        return [], True
    if m == "br" or m in ("braa", "brab", "braaz", "brabz",
                          "blraa", "blrab", "blraaz", "blrabz"):
        return [], False

    successors = []

    def add_target(target: int):
        if func_start <= target < func_end:
            if target not in addr_to_insn:
                return False
            successors.append(target)
        # Outside-function targets are normal exits/tail calls.
        return True

    fallthrough = insn.address + 4
    if m == "b":
        target = _direct_branch_target(insn)
        if target is None:
            return [], False
        return [target], add_target(target)
    if m == "bl" or m == "blr":
        # Calls return to the following instruction; call target is not a CFG
        # successor in this function (and blr may target another function).
        if not add_target(fallthrough):
            return [], False
        return successors, True
    if m.startswith("b.") or m in ("cbz", "cbnz", "tbz", "tbnz"):
        target = _direct_branch_target(insn)
        if target is None:
            return [], False
        ok = add_target(target)
        if not ok:
            return [], False
        if not add_target(fallthrough):
            return [], False
        return successors, True
    if not add_target(fallthrough):
        return [], False
    return successors, True


def _guard_dominates_branch(elf: ModuleElf, func_start: int, func_end: int,
                            guard_cmp_addr: int, branch_idx: int) -> bool:
    """Prove every path from function entry to `br` executes the guard cmp."""
    insns = elf.insns
    branch_addr = insns[branch_idx].address
    addr_to_insn = {
        insn.address: insn for insn in insns
        if func_start <= insn.address < func_end
    }
    if func_start not in addr_to_insn or branch_addr not in addr_to_insn:
        return False

    queue = [func_start]
    visited = set()
    while queue:
        addr = queue.pop()
        # Paths that execute the guard cmp are dominated by it and not searched.
        if addr == guard_cmp_addr:
            continue
        if addr in visited:
            continue
        visited.add(addr)
        if addr == branch_addr:
            return False
        insn = addr_to_insn.get(addr)
        if insn is None:
            return False
        successors, ok = _cfg_successors(insn, func_start, func_end, addr_to_insn)
        if not ok:
            return False
        for target in successors:
            if target != guard_cmp_addr:
                queue.append(target)
    return True


def _taken_path_reenters_branch(elf: ModuleElf, func_start: int, func_end: int,
                                taken_target: int, branch_addr: int) -> bool:
    """Return True if the guard taken path can reach br or cannot be proven safe."""
    insns = elf.insns
    addr_to_insn = {
        insn.address: insn for insn in insns
        if func_start <= insn.address < func_end
    }
    if taken_target not in addr_to_insn:
        return True
    queue = [taken_target]
    visited = set()
    while queue:
        addr = queue.pop()
        if addr == branch_addr:
            return True
        if addr in visited:
            continue
        visited.add(addr)
        insn = addr_to_insn.get(addr)
        if insn is None:
            return True
        successors, ok = _cfg_successors(insn, func_start, func_end, addr_to_insn)
        if not ok:
            return True
        queue.extend(successors)
    return False


def _written_dest_names(insn, reg_base_name: str) -> list[str]:
    m = insn.mnemonic
    if m in ("ldp", "ldnp"):
        indices = (0, 1)
    else:
        indices = (0,)
    names = []
    for oi in indices:
        name = reg_name(insn, oi)
        if reg_base(name) == reg_base_name:
            names.append(name)
    return names


def _call_preserves_index_reg(reg_base_name: str) -> bool:
    # AAPCS64 callee-saved x19-x28. Caller-saved x0-x17/x30 are clobbered;
    # x18 is platform-specific and not assumed preserved; x29 conservatively
    # treated as clobbered for index provenance.
    return re.fullmatch(r"x(?:19|2[0-8])", reg_base_name) is not None


def _nearest_reg_write_is_32bit(elf: ModuleElf, func_start: int,
                                before_idx: int, reg_base_name: str) -> bool:
    """Prove the nearest write to reg_base_name before before_idx is a Wn write.

    Calls clobber caller-saved registers (including x18, which is platform
    specific) and are not crossed for invalidated registers. Other control
    transfers are not modelled by this linear helper and cause rejection.
    """
    insns = elf.insns
    for k in range(before_idx - 1, -1, -1):
        insn = insns[k]
        if insn.address < func_start:
            break
        m = insn.mnemonic
        if m in ("bl", "blr"):
            if not _call_preserves_index_reg(reg_base_name):
                return False
            continue
        if (m in ("b", "br", "ret", "cbz", "cbnz", "tbz", "tbnz", "brk", "hlt", "eret")
                or m.startswith("b.")):
            return False
        if reg_base_name not in written_gp_regs(insn):
            continue
        names = _written_dest_names(insn, reg_base_name)
        return bool(names) and all(name.startswith("w") for name in names)
    return False


def _reg_zero_extended_at_cmp(elf: ModuleElf, func_start: int, func_end: int,
                              cmp_idx: int, idx_reg: str) -> bool:
    """Must-prove idx_reg was produced by a 32-bit write on every path to cmp."""
    insns = elf.insns
    if not (0 <= cmp_idx < len(insns)):
        return False
    cmp_addr = insns[cmp_idx].address
    addr_to_insn = {
        insn.address: insn for insn in insns
        if func_start <= insn.address < func_end
    }
    if func_start not in addr_to_insn or cmp_addr not in addr_to_insn:
        return False

    # state True = current value came from a 32-bit Wn write (high bits zero).
    in_states = {func_start: False}
    queue = [func_start]

    def transfer(state: bool, insn) -> bool:
        m = insn.mnemonic
        if m in ("bl", "blr"):
            if _call_preserves_index_reg(idx_reg):
                return state
            return False
        if idx_reg in written_gp_regs(insn):
            names = _written_dest_names(insn, idx_reg)
            return bool(names) and all(name.startswith("w") for name in names)
        return state

    while queue:
        addr = queue.pop()
        state = in_states[addr]
        if addr == cmp_addr:
            continue
        insn = addr_to_insn.get(addr)
        if insn is None:
            return False
        out_state = transfer(state, insn)
        successors, ok = _cfg_successors(insn, func_start, func_end, addr_to_insn)
        if not ok:
            return False
        for target in successors:
            if target not in in_states:
                in_states[target] = out_state
                queue.append(target)
            else:
                merged = in_states[target] and out_state
                if merged != in_states[target]:
                    in_states[target] = merged
                    queue.append(target)
    return in_states.get(cmp_addr) is True


def _jump_table_index_width_proven(elf: ModuleElf, func_start: int, func_end: int,
                                   guard_cmp_idx: int, cmp_insn,
                                   load_insn, memop, idx_reg: str) -> bool:
    """Prove the compare operand and address index have equal numeric range."""
    cmp_name = reg_name(cmp_insn, 0)
    idx_name = load_insn.reg_name(memop.mem.index) if (
        memop is not None and memop.mem.index
    ) else None
    if not cmp_name or not idx_name:
        return False
    if reg_base(cmp_name) != idx_reg or reg_base(idx_name) != idx_reg:
        return False
    ext = getattr(memop, "ext", ARM64_EXT_INVALID)
    cmp_is_w = cmp_name.startswith("w")
    idx_is_w = idx_name.startswith("w")

    if cmp_is_w:
        if idx_is_w:
            # Explicit UXTW supplies the 32-bit zero extension by itself.
            return ext == ARM64_EXT_UXTW
        if ext != ARM64_EXT_INVALID:
            return False
        return _reg_zero_extended_at_cmp(elf, func_start, func_end, guard_cmp_idx, idx_reg)

    # cmp Xn must pair with a full 64-bit Xn index and no sign/zero extension.
    return not idx_is_w and ext == ARM64_EXT_INVALID


def _jump_table_entry_count(elf: ModuleElf, func_start: int, func_end: int,
                            adr_idx: int, load_idx: int, branch_idx: int,
                            idx_reg: str | None):
    """Prove the unsigned upper-bound guard for a switch jump table.

    Clang emits `cmp wIdx, #imm; b.hi default`, where `b.hi` exits the dispatch
    path to a default block after the final `br`. The guard must dominate that
    `br`, the compare/index widths must match, and the index register used by
    the guard must not be overwritten before the indexed table load.
    """
    if not idx_reg:
        return None
    insns = elf.insns
    if not (0 <= adr_idx < load_idx < branch_idx < len(insns)):
        return None
    branch_addr = insns[branch_idx].address
    guard_hi_idx = None
    guard_cmp_idx = None
    guard_cmp_addr = None
    j = adr_idx - 1
    steps = 0
    while j >= 0 and steps < 16 and insns[j].address >= func_start:
        insn = insns[j]
        if insn.mnemonic == "b.hi" and j - 1 >= 0 and insns[j - 1].address >= func_start:
            cmp_insn = insns[j - 1]
            if (cmp_insn.address + 4 == insn.address and cmp_insn.mnemonic == "cmp"
                    and len(cmp_insn.operands) >= 2
                    and reg_base(reg_name(cmp_insn, 0)) == idx_reg):
                guard_cmp_idx = j - 1
                guard_hi_idx = j
                guard_cmp_addr = cmp_insn.address
                break
        if insn.mnemonic in ("b", "br", "bl", "blr", "ret", "cbz", "cbnz", "tbz", "tbnz") or insn.mnemonic.startswith("b."):
            return None
        j -= 1
        steps += 1
    if guard_hi_idx is None or guard_cmp_addr is None:
        return None

    cmp_insn = insns[guard_cmp_idx]
    imm = imm_value(cmp_insn, 1)
    if imm is None or not (0 <= imm < 256):
        return None

    guard_target = _direct_branch_target(insns[guard_hi_idx])
    func_addrs = {
        insn.address for insn in insns
        if func_start <= insn.address < func_end
    }
    if guard_target is None or guard_target not in func_addrs or guard_target <= branch_addr:
        return None
    # The taken (out-of-range) path must not be able to re-enter the dispatch br.
    if _taken_path_reenters_branch(elf, func_start, func_end, guard_target, branch_addr):
        return None

    # The dispatch sequence must be straight-line from the guard to the final
    # indirect branch; any intervening control transfer invalidates the proof.
    for k in range(guard_hi_idx + 1, branch_idx):
        m = insns[k].mnemonic
        if m in ("b", "br", "bl", "blr", "ret", "cbz", "cbnz", "tbz", "tbnz") or m.startswith("b."):
            return None

    # The compared index register must still hold the loaded index at the load.
    for k in range(guard_cmp_idx + 1, load_idx):
        if idx_reg in written_gp_regs(insns[k]):
            return None

    load_insn = insns[load_idx]
    memop = next((op for op in load_insn.operands if op.type == ARM64_OP_MEM), None)
    if memop is None or not memop.mem.index or not memop.mem.base:
        return None
    if not _jump_table_index_width_proven(
        elf, func_start, func_end, guard_cmp_idx, cmp_insn, load_insn, memop, idx_reg
    ):
        return None

    if not _guard_dominates_branch(elf, func_start, func_end, guard_cmp_addr, branch_idx):
        return None
    return imm + 1


def _read_jump_table_bytes(elf: ModuleElf, rels, target_addr: int, size: int):
    try:
        _sec, _rtype, sym, addend = rels[0]
        shndx = int(sym["st_shndx"])
        sec = elf.sections[shndx]
        if not (sec["sh_flags"] & 0x2) or sec["sh_type"] == "SHT_NOBITS":
            return None
        if sec.name.startswith(".text"):
            return None
        base = (int(sym["st_value"]) if getattr(sym, "name", "") and int(sym["st_value"]) else 0) + int(addend)
        data = sec.data()
        if 0 <= base and base + size <= len(data):
            return data[base:base + size]
        return None
    except Exception:
        pass
    read = getattr(elf, "read_module_data", None)
    if read is not None:
        return read(target_addr, size)
    return None


def _jump_table_load_width_signed(load_insn):
    """Return (access_width_bytes, signed) for the actual load form."""
    m = load_insn.mnemonic
    dst = reg_name(load_insn, 0)
    if not dst:
        return None
    if m == "ldrsw":
        # Only the 64-bit destination form exists; it sign-extends 32 -> 64.
        return (4, True) if dst.startswith("x") else None
    if m == "ldr":
        if dst.startswith("w"):
            return 4, False
        if dst.startswith("x"):
            return 8, False
        return None
    mapping = {
        "ldrb": (1, False),
        "ldrh": (2, False),
        "ldrsb": (1, True),
        "ldrsh": (2, True),
    }
    entry = mapping.get(m)
    if entry is None:
        return None
    if m in ("ldrb", "ldrh"):
        # Unsigned byte/halfword loads write Wt and zero the upper 32 bits.
        return entry if dst.startswith("w") else None
    # Signed byte/halfword loads have both Wt and Xt forms.
    return entry if dst.startswith(("w", "x")) else None


def _jump_table_load_value(chunk: bytes, load_insn) -> int | None:
    """Simulate the final 64-bit register value written by a jump-table load."""
    m = load_insn.mnemonic
    dst = reg_name(load_insn, 0)
    if not dst:
        return None
    mask64 = (1 << 64) - 1
    if m == "ldrsb":
        raw = int.from_bytes(chunk, "little", signed=True)
        if dst.startswith("w"):
            # Sign-extend 8 -> 32 into Wt; the W write zeroes bits 63..32.
            return raw & 0xFFFFFFFF
        if dst.startswith("x"):
            return raw & mask64
        return None
    if m == "ldrsh":
        raw = int.from_bytes(chunk, "little", signed=True)
        if dst.startswith("w"):
            return raw & 0xFFFFFFFF
        if dst.startswith("x"):
            return raw & mask64
        return None
    if m == "ldrsw":
        if not dst.startswith("x"):
            return None
        return int.from_bytes(chunk, "little", signed=True) & mask64
    if m == "ldr":
        if not dst.startswith(("w", "x")):
            return None
        return int.from_bytes(chunk, "little", signed=False) & mask64
    if m in ("ldrb", "ldrh"):
        if not dst.startswith("w"):
            return None
        return int.from_bytes(chunk, "little", signed=False) & mask64
    return None


def _jump_table_add_semantics(add_insn):
    """Validate an ADD Xd, Xbase, X/Woff{, ext}{, LSL #n} operand.

    Returns (off_base_reg, extension_mode, shift_amount), or None when the
    encoding/operand combination is unsupported or inconsistent.
    """
    if len(add_insn.operands) < 3:
        return None
    dst = reg_name(add_insn, 0)
    base = reg_name(add_insn, 1)
    off = reg_name(add_insn, 2)
    if not dst or not base or not off:
        return None
    if not dst.startswith("x") or not base.startswith("x"):
        return None
    off_base = reg_base(off)
    base_base = reg_base(base)
    dst_base = reg_base(dst)
    if not off_base or not base_base or not dst_base:
        return None
    if off_base == base_base:
        return None
    off_op = add_insn.operands[2]
    ext = getattr(off_op, "ext", ARM64_EXT_INVALID)
    if ext == ARM64_EXT_INVALID:
        # ADD (shifted register): 64-bit destination requires a full X source.
        if not off.startswith("x"):
            return None
        mode = "full64"
    elif ext == ARM64_EXT_UXTW:
        if not off.startswith("w"):
            return None
        mode = "uxtw"
    elif ext == ARM64_EXT_SXTW:
        if not off.startswith("w"):
            return None
        mode = "sxtw"
    elif ext == ARM64_EXT_UXTX:
        if not off.startswith("x"):
            return None
        mode = "uxtx"
    elif ext == ARM64_EXT_SXTX:
        if not off.startswith("x"):
            return None
        mode = "sxtx"
    else:
        return None
    shift = getattr(off_op, "shift", None)
    if shift is None:
        shift_amount = 0
    else:
        st, sv = shift.type, shift.value
        if sv == 0 and st in (0, 1):
            shift_amount = 0
        elif st == 1 and 0 <= sv <= 4:
            shift_amount = sv
        else:
            return None
    return off_base, mode, shift_amount


def _jump_table_add_operand_value(load_value: int, mode: str) -> int | None:
    """Apply ADD extended/shifted operand register-width semantics."""
    mask64 = (1 << 64) - 1
    if mode in ("full64", "uxtx", "sxtx"):
        # UXTX/SXTX from an X register are identity in 64-bit arithmetic.
        return load_value & mask64
    low32 = load_value & 0xFFFFFFFF
    if mode == "uxtw":
        return low32
    if mode == "sxtw":
        if low32 & 0x80000000:
            return (low32 | 0xFFFFFFFF00000000) & mask64
        return low32
    return None


def _jump_table_mem_index_shift(load_insn, memop):
    """Parse Capstone index extension and shift; return byte-offset shift or None."""
    if memop is None or not memop.mem.index or not memop.mem.base:
        return None
    if int(memop.mem.disp) != 0:
        return None
    idx_name = load_insn.reg_name(memop.mem.index)
    if not idx_name:
        return None
    ext = getattr(memop, "ext", ARM64_EXT_INVALID)
    if ext == ARM64_EXT_INVALID:
        if not idx_name.startswith("x"):
            return None
    elif ext == ARM64_EXT_UXTW:
        if not idx_name.startswith("w"):
            return None
    else:
        return None
    shift = getattr(memop, "shift", None)
    if shift is None:
        return 0
    st, sv = shift.type, shift.value
    if sv == 0 and st in (0, 1):
        return 0
    if st == 1 and 0 <= sv <= 4:
        return sv
    return None


def is_kcfi_local_jump_table(elf: ModuleElf, func_start: int, func_end: int, idx: int) -> bool:
    """Recognize Clang's local switch jump table (`adr` base + indexed load + br)."""
    insns = elf.insns
    if idx < 0 or idx >= len(insns):
        return False
    branch = insns[idx]
    if branch.mnemonic != "br":
        return False
    br_reg = reg_base(reg_name(branch, 0))
    if not br_reg:
        return False

    # br xT <- add xT, xBase, xOff
    add_idx = None
    j = idx - 1
    while j >= 0 and idx - j <= 8 and insns[j].address >= func_start:
        insn = insns[j]
        if br_reg in written_gp_regs(insn):
            if insn.mnemonic == "add" and len(insn.operands) >= 3:
                add_idx = j
            break
        j -= 1
    if add_idx is None:
        return False
    add_insn = insns[add_idx]
    base_reg = reg_base(reg_name(add_insn, 1))
    off_reg = reg_base(reg_name(add_insn, 2))
    if not base_reg or not off_reg:
        return False

    # xBase <- adr <label inside same function>
    adr_idx = None
    j = add_idx - 1
    while j >= 0 and add_idx - j <= 8 and insns[j].address >= func_start:
        insn = insns[j]
        if base_reg in written_gp_regs(insn):
            if insn.mnemonic == "adr":
                adr_idx = j
            break
        j -= 1
    if adr_idx is None:
        return False
    adr_target = imm_value(insns[adr_idx], 1)
    if adr_target is None or not (func_start <= adr_target < func_end):
        return False

    # xOff <- indexed load from a relocation-backed table address
    load_idx = None
    j = add_idx - 1
    while j >= 0 and add_idx - j <= 10 and insns[j].address >= func_start:
        insn = insns[j]
        if off_reg in written_gp_regs(insn):
            if insn.mnemonic in ("ldrsw", "ldr", "ldrb", "ldrh", "ldrsb", "ldrsh", "ldur"):
                load_idx = j
            break
        j -= 1
    if load_idx is None:
        return False
    load_insn = insns[load_idx]
    memop = None
    for op in load_insn.operands:
        if op.type == ARM64_OP_MEM:
            memop = op
            break
    if memop is None or not memop.mem.index or not memop.mem.base:
        return False
    table_reg = reg_base(load_insn.reg_name(memop.mem.base))
    if not table_reg:
        return False

    table_add_idx = None
    j = load_idx - 1
    while j >= 0 and load_idx - j <= 12 and insns[j].address >= func_start:
        insn = insns[j]
        if table_reg in written_gp_regs(insn):
            if insn.mnemonic == "add":
                table_add_idx = j
            break
        j -= 1
    if table_add_idx is None:
        return False
    pair = elf.reloc_address_pair(table_reg, table_add_idx)
    if pair is None:
        return False

    # Prove the valid index range from the immediately dominating guard, then
    # verify every valid table entry targets an instruction inside this function.
    idx_reg = reg_base(load_insn.reg_name(memop.mem.index))
    entry_count = _jump_table_entry_count(
        elf, func_start, func_end, adr_idx, load_idx, idx, idx_reg
    )
    if entry_count is None:
        return False
    width_info = _jump_table_load_width_signed(load_insn)
    if width_info is None:
        return False
    width, _signed = width_info
    mem_shift_amount = _jump_table_mem_index_shift(load_insn, memop)
    if mem_shift_amount is None:
        return False
    add_semantics = _jump_table_add_semantics(add_insn)
    if add_semantics is None:
        return False
    add_off_base, add_mode, add_shift_amount = add_semantics
    if add_off_base != off_reg:
        return False
    # The ADR base itself must be a 64-bit X register write.
    adr_dst = reg_name(insns[adr_idx], 0)
    if not adr_dst or not adr_dst.startswith("x"):
        return False

    target_addr, _sym_name, rels = pair
    # Actual load address for index i is table + (i << mem_shift_amount);
    # do not assume adjacent table entries are spaced by the load width.
    read_size = ((entry_count - 1) << mem_shift_amount) + width
    table = _read_jump_table_bytes(elf, rels, target_addr, read_size)
    if table is None or len(table) != read_size:
        return False
    insn_index = getattr(elf, "insn_index", None)
    mask64 = (1 << 64) - 1
    for i in range(entry_count):
        offset = i << mem_shift_amount
        chunk = table[offset:offset + width]
        if len(chunk) != width:
            return False
        load_value = _jump_table_load_value(chunk, load_insn)
        if load_value is None:
            return False
        operand_value = _jump_table_add_operand_value(load_value, add_mode)
        if operand_value is None:
            return False
        delta = (operand_value << add_shift_amount) & mask64
        target = (adr_target + delta) & mask64
        if not (func_start <= target < func_end):
            return False
        if insn_index and target not in insn_index:
            return False
    return True


def _raw_leaf_reloc_symbol(elf: ModuleElf, insn, rtypes, allowed: set[str]):
    for _sec, rtype, sym, _addend in elf.relocation_at_text(insn.address):
        if rtype in rtypes and sym is not None:
            name = getattr(sym, "name", "")
            if name in allowed:
                return name
    return None


def _raw_leaf_mem_operand(insn):
    for op in insn.operands:
        if op.type == ARM64_OP_MEM:
            return op
    return None


def _raw_leaf_branch_uses_entry_arg(body, branch, arg_reg: str):
    state = {arg_reg: ("entry_arg", arg_reg)}
    for insn in body:
        if insn.address >= branch.address:
            break
        m = insn.mnemonic
        if m in ("bl", "blr", "br", "ret", "cbz", "cbnz", "tbz", "tbnz", "b") or m.startswith("b."):
            return False, "间接分支前存在其他控制流指令"
        old = dict(state)
        for dst in written_gp_regs(insn):
            state.pop(dst, None)
        if m == "mov":
            dst = reg_base(reg_name(insn, 0))
            src = reg_base(reg_name(insn, 1))
            if dst and src in old:
                state[dst] = old[src]
    br_reg = reg_base(reg_name(branch, 0))
    if state.get(br_reg) == ("entry_arg", arg_reg):
        return True, ""
    return False, f"间接分支目标寄存器 {br_reg} 不是未被覆盖的入口参数 {arg_reg}"


def _raw_leaf_branch_loads_required_table(elf: ModuleElf, body, branch, required_symbols):
    required = set(required_symbols)
    state = {}
    for insn in body:
        if insn.address >= branch.address:
            break
        m = insn.mnemonic
        if m in ("bl", "blr", "br", "ret", "cbz", "cbnz", "tbz", "tbnz", "b") or m.startswith("b."):
            return False, "间接分支前存在其他控制流指令"
        old = dict(state)
        for dst in written_gp_regs(insn):
            state.pop(dst, None)
        if m == "mov":
            dst = reg_base(reg_name(insn, 0))
            src = reg_base(reg_name(insn, 1))
            if dst and src in old:
                state[dst] = old[src]
        elif m == "adrp":
            dst = reg_base(reg_name(insn, 0))
            sym = _raw_leaf_reloc_symbol(elf, insn, (275, 276), required)
            if dst and sym:
                state[dst] = ("reloc_page", sym)
        elif m == "add":
            dst = reg_base(reg_name(insn, 0))
            base = reg_base(reg_name(insn, 1))
            sym = _raw_leaf_reloc_symbol(elf, insn, (277, 278, 284, 285, 286), required)
            if dst and base in old and old[base][0] == "reloc_page" and sym == old[base][1]:
                state[dst] = ("reloc_addr", sym)
        elif m in ("ldr", "ldur"):
            dst = reg_base(reg_name(insn, 0))
            memop = _raw_leaf_mem_operand(insn)
            if not dst or memop is None or not memop.mem.base:
                continue
            base = reg_base(insn.reg_name(memop.mem.base))
            if memop.mem.index:
                # Loading an entry from the table base previously loaded from
                # the required symbol pointer.
                if base in old and old[base][0] == "table_ptr":
                    state[dst] = ("table_entry", old[base][1])
            else:
                sym_lo = _raw_leaf_reloc_symbol(elf, insn, (284, 285, 286), required)
                if sym_lo and base in old and old[base] == ("reloc_page", sym_lo):
                    state[dst] = ("table_ptr", sym_lo)
                elif base in old and old[base][0] == "reloc_addr":
                    state[dst] = ("table_ptr", old[base][1])
    br_reg = reg_base(reg_name(branch, 0))
    val = state.get(br_reg)
    if val and val[0] == "table_entry" and val[1] in required:
        return True, ""
    return False, f"间接分支目标寄存器 {br_reg} 不是来自 {','.join(sorted(required))} 的同一加载结果"


def validate_raw_leaf_specs(elf: ModuleElf, specs, report: Report) -> dict[tuple[str, int], RawLeafSpec]:
    """Validate exact raw-leaf whitelist entries and return allowed branch sites.

    A whitelist entry is accepted only when the exact symbol exists as a small
    leaf function containing exactly one unprotected indirect branch (fits the
    expected argument/relocation shape) and no direct calls.  Missing symbols or
    structural mismatches are warnings (INCOMPLETE), never silent acceptance.
    """
    allowed: dict[tuple[str, int], RawLeafSpec] = {}
    insns = getattr(elf, "insns", [])
    for spec in specs:
        syms = [
            s for s in elf.symbols_by_name.get(spec.symbol, [])
            if _symbol_type(s) == "STT_FUNC"
        ]
        if not syms:
            report.warn(
                "kcfi_whitelisted_symbol_missing",
                f"白名单 raw leaf 符号 {spec.symbol} 不存在；无法确认该豁免仍对应预期函数",
                symbol=spec.symbol,
            )
            continue
        sym = syms[0]
        start = int(sym["st_value"])
        size = int(sym.get("st_size", 0)) if hasattr(sym, "get") else int(sym["st_size"])
        end = start + size
        if size <= 0 or size > spec.max_size or not (elf.text_addr <= start < end <= elf.text_addr + elf.text_size):
            report.warn(
                "kcfi_raw_leaf_structure_mismatch",
                f"白名单 raw leaf {spec.symbol} 的地址/尺寸不符合预期（0x{start:x}, size={size}）",
                symbol=spec.symbol,
            )
            continue
        body = [i for i in insns if start <= i.address < end]
        if not body:
            report.warn(
                "kcfi_raw_leaf_structure_mismatch",
                f"白名单 raw leaf {spec.symbol} 没有可反汇编的函数体",
                symbol=spec.symbol,
            )
            continue
        direct_calls = [i for i in body if i.mnemonic == "bl"]
        branches = [i for i in body if i.mnemonic in ("blr", "br")]
        reason = None
        if direct_calls:
            reason = "包含直接调用，不是最小 raw leaf"
        elif len(branches) != 1:
            reason = f"间接分支数量为 {len(branches)}，预期仅为 1 个"
        else:
            branch = branches[0]
            if spec.expected_arg_reg:
                ok, why = _raw_leaf_branch_uses_entry_arg(body, branch, spec.expected_arg_reg)
                if not ok:
                    reason = why
            elif spec.required_reloc_symbols:
                ok, why = _raw_leaf_branch_loads_required_table(
                    elf, body, branch, spec.required_reloc_symbols
                )
                if not ok:
                    reason = why
        if reason is not None:
            report.warn(
                "kcfi_raw_leaf_structure_mismatch",
                f"白名单 raw leaf {spec.symbol} 结构不符合预期：{reason}",
                symbol=spec.symbol,
            )
            continue
        allowed[(spec.symbol, branches[0].address)] = spec
    return allowed


def _symbol_type(sym) -> str:
    try:
        return sym["st_info"]["type"]
    except Exception:
        return "STT_FUNC"


class LegacyCfiCheck:
    """Emulator for legacy CFI __cfi_check(typeid, target).

    Returns CFI_PASS / CFI_FAIL / CFI_UNKNOWN.  CFI_UNKNOWN is returned for
    unsupported or indeterminate instructions/conditions and must bubble up as
    INCOMPLETE, never as PASS or FAIL.
    """

    MASK = 0xFFFFFFFFFFFFFFFF

    def __init__(self, code: bytes, base: int):
        self.base = base
        self.code = code
        self.end = base + len(code)
        self.md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        self.md.detail = True
        self.insns = {}
        for insn in self.md.disasm(code, base):
            self.insns[insn.address] = insn

    @staticmethod
    def _shift_from_op_str(op_str: str) -> int:
        sm = re.search(r"lsl\s+#(\d+)", op_str)
        return int(sm.group(1)) if sm else 0

    @staticmethod
    def _eval_cond(cond: str, n: int, z: int, c: int, v: int) -> bool | None:
        table = {
            "eq": z == 1,
            "ne": z == 0,
            "cs": c == 1,
            "hs": c == 1,
            "cc": c == 0,
            "lo": c == 0,
            "mi": n == 1,
            "pl": n == 0,
            "vs": v == 1,
            "vc": v == 0,
            "hi": c == 1 and z == 0,
            "ls": c == 0 or z == 1,
            "ge": n == v,
            "lt": n != v,
            "gt": z == 0 and n == v,
            "le": z == 1 or n != v,
            "al": True,
            "nv": False,
        }
        return table.get(cond)

    def check(self, typeid: int, target: int, max_steps: int = 200000) -> str:
        x = [0] * 31
        x[0] = typeid & self.MASK
        x[1] = target & self.MASK
        pc = self.base
        n = z = c = v = 0

        def get_reg(name):
            base = reg_base(name)
            if base and base.startswith("x"):
                idx = int(base[1:])
                return x[idx] if idx < 31 else 0
            if base in ("xzr", "wzr"):
                return 0
            if base and base.startswith("w"):
                idx = int(base[1:])
                return (x[idx] & 0xFFFFFFFF) if idx < 31 else 0
            return 0

        def set_reg(name, val):
            base = reg_base(name)
            if base and base.startswith("x"):
                idx = int(base[1:])
                if idx < 31:
                    x[idx] = val & self.MASK
            elif base and base.startswith("w"):
                idx = int(base[1:])
                if idx < 31:
                    x[idx] = val & 0xFFFFFFFF

        def op_val(insn, idx):
            if idx >= len(insn.operands):
                return None
            op = insn.operands[idx]
            if op.type == ARM64_OP_IMM:
                return op.imm & self.MASK
            if op.type == ARM64_OP_REG:
                return get_reg(insn.reg_name(op.reg))
            return None

        def set_sub_flags(a, b):
            nonlocal n, z, c, v
            a &= self.MASK
            b &= self.MASK
            res = (a - b) & self.MASK
            n = (res >> 63) & 1
            z = 1 if res == 0 else 0
            c = 1 if a >= b else 0
            v = 1 if (((a ^ b) & (a ^ res)) >> 63) & 1 else 0

        def set_add_flags(a, b):
            nonlocal n, z, c, v
            a &= self.MASK
            b &= self.MASK
            res = (a + b) & self.MASK
            n = (res >> 63) & 1
            z = 1 if res == 0 else 0
            c = 1 if res < a else 0
            v = 1 if (((~(a ^ b)) & (a ^ res)) >> 63) & 1 else 0

        for _ in range(max_steps):
            insn = self.insns.get(pc)
            if insn is None:
                return CFI_UNKNOWN
            m = insn.mnemonic
            nxt = pc + insn.size
            if m == "ret":
                return CFI_PASS
            if m == "bl":
                # __cfi_check failure path tail-calls the slowpath/fail handler.
                return CFI_FAIL
            if m in ("bti", "paciasp", "autiasp", "nop", "pacibsp", "autibsp"):
                pc = nxt
                continue
            if m == "b":
                imm = imm_value(insn, 0)
                if imm is None:
                    return CFI_UNKNOWN
                pc = imm
                continue
            if m.startswith("b."):
                cond = m[2:]
                take = self._eval_cond(cond, n, z, c, v)
                if take is None:
                    return CFI_UNKNOWN
                if take:
                    imm = imm_value(insn, 0)
                    if imm is None:
                        return CFI_UNKNOWN
                    pc = imm
                else:
                    pc = nxt
                continue
            if m in ("cbz", "cbnz"):
                val = op_val(insn, 0)
                if val is None:
                    return CFI_UNKNOWN
                take = (val == 0) if m == "cbz" else (val != 0)
                if take:
                    imm = imm_value(insn, 1)
                    if imm is None:
                        return CFI_UNKNOWN
                    pc = imm
                else:
                    pc = nxt
                continue
            if m in ("tbz", "tbnz"):
                val = op_val(insn, 0)
                bit = imm_value(insn, 1)
                target_addr = imm_value(insn, 2)
                if val is None or bit is None or target_addr is None:
                    return CFI_UNKNOWN
                take = ((val >> (bit & 63)) & 1) == 0 if m == "tbz" else ((val >> (bit & 63)) & 1) != 0
                pc = target_addr if take else nxt
                continue
            if m in ("mov", "movz", "movn"):
                dst = reg_name(insn, 0)
                if dst is None:
                    return CFI_UNKNOWN
                op1 = insn.operands[1] if len(insn.operands) > 1 else None
                if op1 is None:
                    return CFI_UNKNOWN
                if op1.type == ARM64_OP_REG:
                    src = reg_name(insn, 1)
                    if src is None:
                        return CFI_UNKNOWN
                    set_reg(dst, get_reg(src))
                elif op1.type == ARM64_OP_IMM:
                    imm = op1.imm & self.MASK
                    shift = self._shift_from_op_str(insn.op_str)
                    if m == "movn":
                        # movn aliases are 16-bit immediates; full 32/64-bit
                        # immediates are expressed as mov/movz-like values by capstone.
                        if imm <= 0xFFFF:
                            set_reg(dst, (~((imm << shift) & self.MASK)) & self.MASK)
                        else:
                            set_reg(dst, (~imm) & self.MASK)
                    elif m == "movz" or shift:
                        set_reg(dst, (imm << shift) & self.MASK)
                    else:
                        set_reg(dst, imm)
                else:
                    return CFI_UNKNOWN
                pc = nxt
                continue
            if m == "movk":
                dst = reg_name(insn, 0)
                imm = imm_value(insn, 1)
                if dst is None or imm is None:
                    return CFI_UNKNOWN
                shift = self._shift_from_op_str(insn.op_str)
                val = get_reg(dst)
                mask = ~(0xFFFF << shift) & self.MASK
                set_reg(dst, (val & mask) | (((imm & 0xFFFF) << shift) & self.MASK))
                pc = nxt
                continue
            if m == "adrp":
                dst = reg_name(insn, 0)
                imm = imm_value(insn, 1)
                if dst is None or imm is None:
                    return CFI_UNKNOWN
                set_reg(dst, imm)
                pc = nxt
                continue
            if m in ("add", "adds", "sub", "subs"):
                dst = reg_name(insn, 0)
                a = op_val(insn, 1)
                b = op_val(insn, 2)
                if dst is None or a is None or b is None:
                    return CFI_UNKNOWN
                if m.startswith("sub"):
                    if m == "subs":
                        set_sub_flags(a, b)
                    val = (a - b) & self.MASK
                else:
                    if m == "adds":
                        set_add_flags(a, b)
                    val = (a + b) & self.MASK
                set_reg(dst, val)
                pc = nxt
                continue
            if m == "ror":
                dst = reg_name(insn, 0)
                src = reg_name(insn, 1)
                sh = imm_value(insn, 2)
                if dst is None or src is None or sh is None:
                    return CFI_UNKNOWN
                sh = sh & 63
                val = get_reg(src) & self.MASK
                set_reg(dst, ((val >> sh) | (val << ((64 - sh) & 63))) & self.MASK)
                pc = nxt
                continue
            if m in ("cmp", "cmn", "tst"):
                a_op, b_op = insn.operands[0], insn.operands[1]
                if a_op.type == ARM64_OP_REG:
                    a = get_reg(reg_name(insn, 0))
                elif a_op.type == ARM64_OP_IMM:
                    a = a_op.imm & self.MASK
                else:
                    return CFI_UNKNOWN
                if b_op.type == ARM64_OP_REG:
                    b = get_reg(reg_name(insn, 1))
                elif b_op.type == ARM64_OP_IMM:
                    b = b_op.imm & self.MASK
                else:
                    return CFI_UNKNOWN
                if m == "cmp":
                    set_sub_flags(a, b)
                elif m == "cmn":
                    set_add_flags(a, b)
                else:  # tst = ands, C/V cleared, N/Z from result
                    res = (a & b) & self.MASK
                    n = (res >> 63) & 1
                    z = 1 if res == 0 else 0
                    c = 0
                    v = 0
                pc = nxt
                continue
            # Unsupported instruction: do not masquerade as a definite failure or pass.
            return CFI_UNKNOWN
        return CFI_UNKNOWN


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
            if (sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"]
                    and sym["st_shndx"] == self.text_index):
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
        # Overlapping/aliased function symbols can disassemble the same address
        # more than once; keep one instruction per address so sequence checks
        # and insn_index cannot be confused by duplicates.
        deduped = []
        last_addr = None
        for insn in insns:
            if last_addr is not None and insn.address == last_addr:
                continue
            deduped.append(insn)
            last_addr = insn.address
        self.insns = deduped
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
        """Yield every .rela.text* relocation at addr (no type filtering)."""
        for sec_name, off, rtype, sym, addend in self.relocations():
            # Instruction relocations live in .rela.text / .rela.text.<func> for .text.
            if not sec_name.startswith(".rela.text"):
                continue
            if off == addr:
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

    # AArch64 relocation types used by ADRP + ADD/LDR address formation.
    REL_ADRP_PAGE = (275, 276)  # ADR_PREL_PG_HI21, ADR_PREL_PG_HI21_NC
    REL_ADDR_LO12 = (277, 278, 284, 285, 286)  # ADD_ABS_LO12_NC + LDST*_ABS_LO12_NC
    REL_GOT = (311, 312)  # ADR_GOT_PAGE / LD64_GOT_LO12_NC (indirect load, not static address)

    def reloc_address_pair(self, xreg: str, idx: int):
        """Resolve exact relocation-backed ADRP+ADD/LDR pairs.

        Returns (target_addr, symbol_name_or_none, rels) where rels is the list of
        (section, rtype, sym, addend) tuples, or None when the pair is not backed
        by a precise relocation pair.  Page values from capstone are never used
        as a fallback because they cannot distinguish a real static address from
        an unrelated register value; callers must treat None as UNKNOWN.
        """
        if idx < 0 or idx >= len(self.insns):
            return None
        insn = self.insns[idx]
        if insn.mnemonic not in ("add", "ldr", "ldrb", "ldrh", "ldrsw"):
            return None
        if insn.mnemonic == "add":
            if len(insn.operands) < 2 or insn.operands[1].type != ARM64_OP_REG:
                return None
            base_reg = reg_base(reg_name(insn, 1))
        else:
            mem = ldr_base_disp(insn)
            if mem is None:
                return None
            base_reg = reg_base(mem[0])
        if not base_reg:
            return None
        # Find the ADRP that defines base_reg within a short straight-line window.
        j = idx - 1
        adrp_idx = None
        while j >= 0 and idx - j <= 12:
            prev = self.insns[j]
            if is_write_to(prev, base_reg):
                if prev.mnemonic == "adrp":
                    adrp_idx = j
                break
            j -= 1
        if adrp_idx is None:
            return None
        adrp_insn = self.insns[adrp_idx]

        rel_op = list(self.relocation_at_text(insn.address))
        rel_page = list(self.relocation_at_text(adrp_insn.address))

        # GOT loads are indirect pointer loads, not static addresses.
        if any(r[1] in self.REL_ADDR_LO12 for r in rel_op):
            lo_rel = [r for r in rel_op if r[1] in self.REL_ADDR_LO12]
        else:
            return None
        if any(r[1] in self.REL_GOT for r in rel_op) or any(r[1] in self.REL_GOT for r in rel_page):
            return None
        page_rel = [r for r in rel_page if r[1] in self.REL_ADRP_PAGE]
        if not page_rel:
            return None

        # Prefer the relocation that carries a named symbol; section relocations use addend.
        chosen = lo_rel[0]
        _, rtype, sym, addend = chosen
        if sym is None:
            return None
        if sym.name and sym["st_value"]:
            target = int(sym["st_value"]) + int(addend)
        else:
            # Local section symbol: addend is the offset within that section.
            target = int(addend)

        # Cross-check against the page relocation symbol when both are named;
        # a mismatched pair means instruction rewriting or an unsupported encoding.
        page_sym = page_rel[0][2]
        if sym.name and page_sym is not None and page_sym.name:
            if sym["st_shndx"] != page_sym["st_shndx"]:
                return None
        elif sym["st_shndx"] != page_sym["st_shndx"]:
            return None

        sym_name = sym.name or (page_sym.name if page_sym is not None else None) or None
        rels = lo_rel + page_rel
        return target, sym_name, rels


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
            if m in ("mov", "movz", "movn"):
                if len(insn.operands) >= 2 and insn.operands[1].type == ARM64_OP_IMM:
                    imm = insn.operands[1].imm & 0xFFFFFFFFFFFFFFFF
                    shift = LegacyCfiCheck._shift_from_op_str(insn.op_str)
                    if m == "movn":
                        if imm <= 0xFFFF:
                            imm = (~((imm << shift) & 0xFFFFFFFFFFFFFFFF)) & 0xFFFFFFFFFFFFFFFF
                        else:
                            imm = (~imm) & 0xFFFFFFFFFFFFFFFF
                    elif shift:
                        imm = (imm << shift) & 0xFFFFFFFFFFFFFFFF
                    return Prov("imm", value=imm)
                src = reg_name(insn, 1)
                if src:
                    return trace_reg(elf, func_start, insn.address, src, depth + 1)
                return Prov("unknown")
            if m == "adrp":
                # look ahead for add/ldr consuming this reg; only relocation-backed
                # pairs are accepted.  An unresolved adrp is UNKNOWN, never static_addr.
                if j + 1 < len(insns) and insns[j + 1].address < func_start + 0x100000:
                    target_pair = elf.reloc_address_pair(target, j + 1)
                    if target_pair:
                        taddr, sym_name, rels = target_pair
                        return Prov("static_addr", static_addr=taddr, reloc=rels, note=sym_name)
                return Prov("unknown", note="unresolved_adrp")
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


def trace_imm_before(elf: ModuleElf, func_start: int, before_idx: int, reg: str,
                     bits: int = 64, window: int = 48) -> int | None:
    """Reconstruct an immediate value written to reg before insn index before_idx.

    Handles mov/movz/movn and any number of later movk chunks.  Returns None
    when the register is not initialized by immediates before before_idx (e.g.
    it came from a load or a call); callers must treat None as unresolved.
    """
    mask = (1 << bits) - 1
    target = reg_base(reg)
    if target is None:
        return None
    chunks: dict[int, int] = {}
    j = before_idx - 1
    steps = 0
    while j >= 0 and steps < window:
        insn = elf.insns[j]
        if insn.address < func_start:
            break
        if not is_write_to(insn, target):
            j -= 1
            steps += 1
            continue
        m = insn.mnemonic
        if m == "movk":
            imm = imm_value(insn, 1)
            if imm is None:
                return None
            shift = LegacyCfiCheck._shift_from_op_str(insn.op_str)
            if shift >= bits or shift % 16:
                return None
            # Scanning backwards, the first write seen for a lane is the
            # latest write to that lane; never let an earlier MOVK overwrite it.
            if shift not in chunks:
                chunks[shift] = imm & 0xFFFF
            j -= 1
            steps += 1
            continue
        if m in ("mov", "movz", "movn"):
            if len(insn.operands) < 2:
                return None
            op1 = insn.operands[1]
            if op1.type == ARM64_OP_REG:
                src = reg_name(insn, 1)
                if src is None:
                    return None
                src_base = reg_base(src)
                if src_base in ("xzr", "wzr"):
                    val = 0
                else:
                    val = trace_imm_before(elf, func_start, j, src, bits, window)
                    if val is None:
                        return None
            elif op1.type == ARM64_OP_IMM:
                imm = op1.imm & mask
                shift = LegacyCfiCheck._shift_from_op_str(insn.op_str)
                if shift >= bits:
                    return None
                if m == "movn":
                    if op1.imm < 0:
                        # Capstone may keep a negative MOVN alias as movn;
                        # the immediate is already sign-extended.
                        val = op1.imm & mask
                    elif imm <= 0xFFFF:
                        val = (~((imm << shift) & mask)) & mask
                    else:
                        val = (~imm) & mask
                elif m == "movz" or shift:
                    val = (imm << shift) & mask
                else:
                    val = imm & mask
            else:
                return None
            for sh, cv in chunks.items():
                if sh + 16 <= bits:
                    val = (val & ~(0xFFFF << sh)) | (cv << sh)
            return val & mask
        return None
    # MOVK only: valid only if the recorded chunks cover every bit of the
    # target width (e.g. low+high MOVK for a 32-bit KCFI hash).  A partial
    # MOVK sequence leaves unknown bits and must stay unresolved.
    coverage = 0
    for sh in chunks:
        if sh + 16 <= bits:
            coverage |= 0xFFFF << sh
    if chunks and coverage == mask:
        val = 0
        for sh, cv in chunks.items():
            if sh + 16 <= bits:
                val = (val & ~(0xFFFF << sh)) | (cv << sh)
        return val & mask
    return None


def handle_legacy(elf: ModuleElf, meta: dict, symbols: dict, report: Report, emulator: LegacyCfiCheck | None):
    # instrumentation presence
    has_slowpath = any(n.startswith("__cfi_slowpath") for n in elf.symbols_by_name)
    if not has_slowpath:
        report.fail("legacy_no_slowpath", "KMI 为 legacy shadow CFI，但模块未导入/引用 __cfi_slowpath*，可能未按 CFI 编译")
        return

    checked = 0
    total_relocs = 0
    protected_dynamic = 0
    for sec_name, off, rtype, sym, addend in elf.relocations():
        if rtype not in (282, 283):
            continue
        if not (sym is not None and sym.name and sym.name.startswith("__cfi_slowpath")):
            continue
        total_relocs += 1
        call_addr = off
        fn = elf.function_for(call_addr)
        if not fn:
            report.incomplete(
                "legacy_site_outside_function",
                f"__cfi_slowpath* 重定位 @0x{call_addr:x} 无法归属到模块函数，无法检查该调用点",
            )
            continue
        func_start, func_end, func_name = fn
        idx = elf.insn_index.get(call_addr)
        if idx is None:
            report.incomplete(
                "legacy_site_not_disassembled",
                f"{func_name} @0x{call_addr:x} 的 __cfi_slowpath* 调用点无法在反汇编中定位",
            )
            continue
        # Verify both the protection call and the matching indirect branch.
        site_ok, site_reason, typeid, branch_addr, target_reg = verify_legacy_slowpath_site(
            elf, func_start, func_end, call_addr
        )
        if not site_ok:
            report.incomplete(
                "legacy_unprotected_call_site",
                f"{func_name} @0x{call_addr:x} 的 __cfi_slowpath* 调用未能证明与后续间接分支配对"
                f"（原因={site_reason}），不能静默通过",
                function=func_name, call_address=f"0x{call_addr:x}",
                reason=site_reason,
                branch_address=f"0x{branch_addr:x}" if branch_addr is not None else None,
                target_register=target_reg,
            )
            continue
        # x1 held the target; find its provenance for static/resolver checks.
        p = trace_reg(elf, func_start, call_addr, "x1")
        checked += 1
        if p.kind == "resolver_call" or (p.kind == "static_addr" and p.note and LEGACY_RESOLVER_RE.search(p.note)):
            target_name = p.string
            if target_name and target_name in symbols:
                cand = symbols[target_name]
                # pick text symbol
                cand = [c for c in cand if c[1] in "TtWw"] or cand
                target_addr = cand[0][0]
                if emulator is None or typeid is None:
                    report.incomplete(
                        "legacy_check_unresolved",
                        f"{func_name} @0x{call_addr:x} 的运行时解析目标 {target_name} 缺少可用的 typeid 或 KMI __cfi_check 模拟器，无法判定",
                    )
                    continue
                result = emulator.check(typeid, target_addr)
                if result == CFI_FAIL:
                    report.fail(
                        "legacy_raw_kallsyms_call",
                        f"{func_name} @0x{call_addr:x} 将 kallsyms/运行时解析得到的 {target_name} 原始地址 "
                        f"0x{target_addr:x} 传入受 CFI 检查的间接调用；KMI 的 __cfi_check(typeid=0x{typeid:x}, target) 返回失败，"
                        "严格 CFI 下会走 CFI failure panic",
                        function=func_name, call_address=f"0x{call_addr:x}", target=target_name,
                        target_address=f"0x{target_addr:x}", typeid=f"0x{typeid:x}",
                    )
                elif result == CFI_PASS:
                    report.info(
                        "legacy_kallsyms_checked",
                        f"{func_name} @0x{call_addr:x} 的 {target_name} 地址通过 KMI __cfi_check 校验",
                    )
                else:
                    report.incomplete(
                        "legacy_check_unknown",
                        f"{func_name} @0x{call_addr:x} 的 __cfi_check 模拟返回 UNKNOWN（typeid=0x{typeid:x}, target=0x{target_addr:x}），无法证明安全",
                        function=func_name, call_address=f"0x{call_addr:x}", target=target_name,
                    )
            elif target_name:
                report.incomplete(
                    "legacy_symbol_not_in_system_map",
                    f"{func_name} @0x{call_addr:x} 运行时解析的符号 {target_name} 不在 KMI System.map 中，无法验证 __cfi_check",
                    function=func_name, call_address=f"0x{call_addr:x}", target=target_name,
                )
            else:
                report.incomplete(
                    "legacy_resolver_unresolved",
                    f"{func_name} @0x{call_addr:x} 的 CFI 间接调用目标来自运行时符号解析"
                    f"({p.call_symbol or p.note or 'kallsyms/resolver'})，未能提取目标符号名",
                    function=func_name, call_address=f"0x{call_addr:x}",
                )
        elif p.kind == "static_addr":
            taddr = p.static_addr or 0
            name = p.note or elf.symbol_at(taddr) or hex(taddr)
            in_module_text = elf.text_addr <= taddr < elf.text_addr + elf.text_size
            in_kernel_symbols = any(
                addr == taddr for entries in symbols.values() for addr, _kind, _prefix in entries
            )
            if not in_module_text and not in_kernel_symbols:
                report.fail(
                    "legacy_static_target_outside_text",
                    f"{func_name} @0x{call_addr:x} 的静态 CFI 目标 {name} (0x{taddr:x}) "
                    "不在模块 .text，也不在 KMI System.map 的符号地址中；严格 CFI 下不可接受",
                    function=func_name, call_address=f"0x{call_addr:x}", target=name,
                    target_address=f"0x{taddr:x}",
                )
                continue
            if emulator is None or typeid is None:
                report.incomplete(
                    "legacy_static_check_unresolved",
                    f"{func_name} @0x{call_addr:x} 静态目标 {name} 缺少可用的 typeid 或 __cfi_check 模拟器，未验证",
                )
                continue
            result = emulator.check(typeid, taddr)
            if result == CFI_FAIL:
                report.fail(
                    "legacy_static_target_fail",
                    f"{func_name} @0x{call_addr:x} 的静态 CFI 调用目标 {name} (0x{taddr:x}) 未通过 KMI __cfi_check(typeid=0x{typeid:x})",
                    function=func_name, call_address=f"0x{call_addr:x}", target=name,
                    target_address=f"0x{taddr:x}", typeid=f"0x{typeid:x}",
                )
            elif result == CFI_PASS:
                report.info(
                    "legacy_static_target",
                    f"{func_name} @0x{call_addr:x} 静态目标 {name} 通过 KMI __cfi_check 校验",
                )
            else:
                report.incomplete(
                    "legacy_check_unknown",
                    f"{func_name} @0x{call_addr:x} 的静态目标 {name} (0x{taddr:x}) 的 __cfi_check 模拟返回 UNKNOWN，无法证明安全",
                    function=func_name, call_address=f"0x{call_addr:x}", target=name,
                )
        else:
            # Call site has a verified __cfi_slowpath call paired with its
            # indirect branch.  A runtime-loaded target is checked by the
            # kernel at runtime; track it as protected instead of warning.
            protected_dynamic += 1
            report.info(
                "legacy_dynamic_target_protected",
                f"{func_name} @0x{call_addr:x} 的目标来源为 {p.kind}，但调用点已由 __cfi_slowpath*"
                f" 与后续 {target_reg} 间接分支配对保护",
                function=func_name, call_address=f"0x{call_addr:x}", provenance=p.kind,
                branch_address=f"0x{branch_addr:x}" if branch_addr is not None else None,
            )
    report.info("legacy_slowpath_sites", f"共扫描 {checked}/{total_relocs} 个 __cfi_slowpath* 调用点")
    if total_relocs == 0:
        report.incomplete("legacy_no_sites", "未枚举到任何 __cfi_slowpath* 重定位调用点，覆盖范围无法确认")
    if protected_dynamic:
        report.info(
            "legacy_dynamic_targets",
            f"{protected_dynamic} 个调用点的目标由运行时动态取得，但调用点已与 __cfi_slowpath* 配对，由内核 CFI 在运行时校验",
        )


def extract_typeid_before(elf: ModuleElf, func_start: int, call_addr: int) -> int | None:
    """Extract x0 typeid built by mov/movz/movn/movk before a legacy CFI call."""
    idx = elf.insn_index.get(call_addr)
    if idx is None:
        return None
    return trace_imm_before(elf, func_start, idx, "x0", bits=64)


def extract_kcfi_hash_before(elf: ModuleElf, func_start: int, idx: int):
    """Extract the expected 32-bit KCFI hash from the strict check prefix before idx.

    Expected ARM64 sequence (the brk must be guarded by the conditional branch):

        ldur/ldr wH, [xT, #-4]        ; load type hash for indirect target xT
        ... movz/mov/movn + movk ...  ; build expected hash in wE
        cmp wH, wE                    ; hash check
        b.eq 1f                       ; skip trap on match
        brk #(0x8220 + xT)            ; x8 -> #0x8228
    1: blr/br xT                     ; indirect branch / tail call

    Returns (hash_or_None, reason) where reason is "ok", "unprotected" or
    "incomplete".  Missing trap is "unprotected"; any malformed or ambiguous
    sequence is "incomplete" and must never be reported as a pass.
    """
    if idx < 0 or idx >= len(elf.insns):
        return None, "incomplete"

    branch = elf.insns[idx]
    if branch.mnemonic not in ("blr", "br"):
        return None, "incomplete"

    # Distinguish a completely absent KCFI prefix from a malformed one.
    look_start = max(0, idx - 8)
    if not any(i.mnemonic == "brk" for i in elf.insns[look_start:idx]):
        return None, "unprotected"

    if idx < 3:
        return None, "incomplete"
    target_reg = reg_base(reg_name(branch, 0))
    if target_reg is None or not re.match(r"^x(?:[0-9]|[12][0-9]|30)$", target_reg):
        return None, "incomplete"
    brk_insn = elf.insns[idx - 1]
    cond_insn = elf.insns[idx - 2]
    cmp_insn = elf.insns[idx - 3]

    # Clang encodes the indirect target register in the KCFI trap immediate:
    # brk #(0x8220 + target_reg_number), e.g. x8 -> #0x8228.
    expected_brk = 0x8220 + int(target_reg[1:])
    if brk_insn.mnemonic != "brk" or imm_value(brk_insn, 0) != expected_brk:
        return None, "incomplete"
    if cond_insn.mnemonic != "b.eq" or imm_value(cond_insn, 0) != branch.address:
        return None, "incomplete"
    if cmp_insn.mnemonic != "cmp" or len(cmp_insn.operands) != 2:
        return None, "incomplete"

    r0 = reg_name(cmp_insn, 0)
    r1 = reg_name(cmp_insn, 1)
    if not r0 or not r1 or not (r0.startswith("w") and r1.startswith("w")):
        return None, "incomplete"

    cmp_global_idx = idx - 3
    v0 = trace_imm_before(elf, func_start, cmp_global_idx, r0, bits=32, window=48)
    v1 = trace_imm_before(elf, func_start, cmp_global_idx, r1, bits=32, window=48)
    if (v0 is None) == (v1 is None):
        # Both operands unknown, or both look like immediate-built constants:
        # no unique loaded hash / expected immediate relationship.
        return None, "incomplete"
    if v0 is not None:
        expected = v0 & 0xFFFFFFFF
        hash_base = reg_base(r1)
    else:
        expected = v1 & 0xFFFFFFFF
        hash_base = reg_base(r0)
    if hash_base is None:
        return None, "incomplete"

    # Find the instruction that defines the loaded hash register, without
    # crossing a function boundary or scanning an unbounded window.
    load_idx = None
    j = cmp_global_idx - 1
    steps = 0
    while j >= 0 and steps < 48:
        insn = elf.insns[j]
        if insn.address < func_start:
            break
        if is_write_to(insn, hash_base):
            load_idx = j
            break
        j -= 1
        steps += 1
    if load_idx is None:
        return None, "incomplete"

    load_insn = elf.insns[load_idx]
    if load_insn.mnemonic not in ("ldur", "ldr"):
        return None, "incomplete"
    dest = reg_name(load_insn, 0)
    if not dest or not dest.startswith("w") or reg_base(dest) != hash_base:
        return None, "incomplete"
    mem = ldr_base_disp(load_insn)
    if mem is None:
        return None, "incomplete"
    base_reg, disp = mem
    if reg_base(base_reg) != target_reg or disp != -4:
        return None, "incomplete"

    # The branch target register must not be overwritten between the hash load
    # and the indirect branch, otherwise the checked object is not the target.
    for j in range(load_idx + 1, idx):
        if is_write_to(elf.insns[j], target_reg):
            return None, "incomplete"

    return expected, "ok"

def handle_kcfi(elf: ModuleElf, meta: dict, symbols: dict, report: Report, raw_leaf_specs=None):
    if not any(n.startswith("__kcfi_typeid_") for n in elf.symbols_by_name):
        report.fail("kcfi_no_typeids", "KMI 为 KCFI，但模块没有 __kcfi_typeid_* 符号，可能未按 KCFI 编译")
    specs = RAW_LEAF_SPECS if raw_leaf_specs is None else raw_leaf_specs
    raw_leaf_branches = validate_raw_leaf_specs(elf, specs, report)
    checked_sites = 0
    total_indirect = 0
    checked_static = 0
    checked_kallsyms = 0
    checked_dynamic = 0
    checked_whitelisted = 0
    local_jump_tables = 0
    for idx, insn in enumerate(elf.insns):
        if insn.mnemonic not in ("blr", "br"):
            continue
        total_indirect += 1
        fn = elf.function_for(insn.address)
        if not fn:
            report.incomplete(
                "kcfi_branch_outside_function",
                f"间接分支 {insn.mnemonic} @0x{insn.address:x} 不在已知模块函数内，无法检查 KCFI 前缀",
            )
            continue
        func_start, func_end, func_name = fn
        if insn.mnemonic == "br" and is_kcfi_local_jump_table(elf, func_start, func_end, idx):
            local_jump_tables += 1
            report.info(
                "kcfi_local_jump_table",
                f"{func_name} @0x{insn.address:x} 的 br 为局部 switch 跳转表，不是跨函数间接调用",
            )
            continue
        hash_val, reason = extract_kcfi_hash_before(elf, func_start, idx)
        if hash_val is None:
            if reason == "unprotected":
                if (func_name, insn.address) in raw_leaf_branches:
                    checked_whitelisted += 1
                    report.info(
                        "kcfi_whitelisted_raw_leaf",
                        f"{func_name} @0x{insn.address:x} 的未受 KCFI 保护分支属于已精确校验的 raw leaf 白名单",
                        function=func_name, call_address=f"0x{insn.address:x}",
                    )
                else:
                    report.incomplete(
                        "kcfi_unprotected_indirect_branch",
                        f"{func_name} @0x{insn.address:x} 的 {insn.mnemonic} 前未发现 KCFI 检查前缀（brk #0x8228），不能静默通过",
                        function=func_name, call_address=f"0x{insn.address:x}",
                    )
            else:
                report.incomplete(
                    "kcfi_unresolved_hash",
                    f"{func_name} @0x{insn.address:x} 的 {insn.mnemonic} 前 KCFI 检查前缀无法完整解析哈希",
                    function=func_name, call_address=f"0x{insn.address:x}",
                )
            continue
        checked_sites += 1
        target_reg = reg_base(reg_name(insn, 0))
        if not target_reg:
            report.incomplete(
                "kcfi_unknown_target_reg",
                f"{func_name} @0x{insn.address:x} 的 {insn.mnemonic} 目标寄存器无法识别",
            )
            continue
        p = trace_reg(elf, func_start, insn.address, target_reg)
        expected_bytes = struct.pack("<I", hash_val & 0xFFFFFFFF).hex()
        if p.kind == "static_addr" and p.static_addr is not None:
            taddr = p.static_addr
            checked_static += 1
            # module text target: verify KCFI hash prefix at target-4
            if not (elf.text_addr <= taddr < elf.text_addr + elf.text_size):
                report.incomplete(
                    "kcfi_static_outside_module_text",
                    f"{func_name} @0x{insn.address:x} 静态目标 0x{taddr:x} 不在模块 .text 中，无法离线读取 KCFI 前缀",
                )
                continue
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
                report.incomplete(
                    "kcfi_static_no_prefix",
                    f"{func_name} @0x{insn.address:x} 静态目标 0x{taddr:x} 缺少 -4 处类型哈希前缀",
                )
        elif p.kind == "resolver_call":
            target_name = p.string
            if not target_name:
                report.incomplete(
                    "kcfi_runtime_resolver",
                    f"{func_name} @0x{insn.address:x} 的 KCFI 间接调用目标来自运行时解析({p.call_symbol or 'resolver'})，未能提取目标符号名",
                )
                continue
            checked_kallsyms += 1
            if target_name not in symbols:
                report.incomplete(
                    "kcfi_symbol_not_in_system_map",
                    f"{func_name} @0x{insn.address:x} 运行时解析的符号 {target_name} 不在 KMI System.map 中，无法验证 KCFI 类型哈希",
                    function=func_name, call_address=f"0x{insn.address:x}", target=target_name,
                )
                continue
            cands = symbols[target_name]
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
                text_cands = [c for c in cands if c[1] in "TtWw"]
                if text_cands:
                    report.fail(
                        "kcfi_kallsyms_no_typeid",
                        f"{func_name} @0x{insn.address:x} 运行时解析调用的 {target_name} 在 vmlinux 中缺少 KCFI 类型哈希前缀",
                        function=func_name, call_address=f"0x{insn.address:x}", target=target_name,
                    )
                else:
                    report.incomplete(
                        "kcfi_kallsyms_unknown_symbol",
                        f"{func_name} @0x{insn.address:x} 运行时解析的符号 {target_name} 不在 System.map 文本符号中",
                    )
        elif p.kind in ("load", "unknown"):
            # extract_kcfi_hash_before() above already proved this call site
            # has the strict KCFI check prefix.  A runtime-loaded target is
            # checked by that code at runtime; do not misreport the call as
            # unprotected merely because its target provenance is dynamic.
            checked_dynamic += 1
            report.info(
                "kcfi_dynamic_target_protected",
                f"{func_name} @0x{insn.address:x} 的目标来源为 {p.kind}，"
                "但调用点已通过严格 KCFI 前缀校验（类型哈希在运行时检查）",
                function=func_name, call_address=f"0x{insn.address:x}", provenance=p.kind,
            )
        else:
            report.incomplete(
                "kcfi_unknown_target",
                f"{func_name} @0x{insn.address:x} 的 KCFI 间接调用目标来源无法解析（kind={p.kind}），不能静默通过",
                function=func_name, call_address=f"0x{insn.address:x}",
            )
    report.info(
        "kcfi_sites",
        f"共扫描 {total_indirect} 个间接分支，其中 {checked_sites} 个带 KCFI 检查前缀"
        f"（静态模块目标 {checked_static}，运行时解析符号 {checked_kallsyms}，动态目标 {checked_dynamic}），"
        f"局部跳转表 {local_jump_tables} 个，精确白名单 raw leaf 分支 {checked_whitelisted} 个",
    )
    if checked_sites == 0:
        report.incomplete("kcfi_no_check_sites", "未识别到任何 KCFI 检查调用点，覆盖范围无法确认")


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
    runtime_syms = sorted(
        n for n in elf.symbols_by_name
        if n in ("module_alloc", "set_memory_x", "set_memory_ro", "set_memory_rw",
                 "ksu_gate_resolve_allocators", "ksu_gate_alloc_code",
                 "ksu_gate_make_code_rx", "ksu_gate_make_page_ro", "ksu_gate_make_page_rw")
    )
    runtime_literals = set()
    for sec in getattr(elf, "sections", []):
        if sec.name.startswith(".rela") or sec["sh_type"] == "SHT_NOBITS":
            continue
        try:
            data = sec.data()
        except Exception:
            continue
        for lit in (b"module_alloc\0", b"set_memory_x\0", b"set_memory_ro\0",
                    b"set_memory_rw\0", b"gate_template_\0"):
            if lit in data:
                runtime_literals.add(lit[:-1].decode())
    runtime_suspicious = runtime_syms or sorted(runtime_literals)
    if not gate_syms and not runtime_suspicious:
        return
    if not meta.get("cfi_enforced", True):
        report.warn(
            "permanent_gate_not_enforced",
            f"检测到永久 Gate/运行时改页逻辑（{', '.join((gate_syms or runtime_suspicious)[:4])}），但该 KMI 未强制 CFI",
        )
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
    if gate_syms:
        report.fail(
            "permanent_gate_cfi_incompatible",
            f"模块包含永久 Gate 实现（{', '.join(gate_syms[:6])}{' 等' if len(gate_syms) > 6 else ''}）。{why}",
            symbols=gate_syms[:20], cfi_mode=mode,
        )
    if runtime_suspicious:
        report.fail(
            "permanent_gate_runtime_code",
            f"模块导入或引用了运行期分配/修改可执行页的接口/字符串（{', '.join(runtime_suspicious[:8])}）；"
            "即使 Gate 改名，生成的裸可执行页仍无合法 CFI 元数据，严格 CFI 下不可接受。",
            symbols=runtime_syms[:20], literals=runtime_suspicious[:20], cfi_mode=mode,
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
        print(f"[cfi-check] ERROR: 无法解析模块 ELF: {e}", file=sys.stderr)
        return 2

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
                print(f"[cfi-check] ERROR: 未知 CFI 模式: {meta.get('cfi_mode')}", file=sys.stderr)
                return 2
    finally:
        elf.close()

    report.print()
    status = report.status()
    if args.json:
        result = {
            "kmi": args.kmi,
            "ko": str(args.ko),
            "cfi_mode": meta.get("cfi_mode"),
            "cfi_enforced": meta.get("cfi_enforced"),
            "status": status,
            "failures": len(report.failures()),
            "warnings": len(report.warnings()),
            "issues": [
                {"level": i.level, "code": i.code, "message": i.message, "details": i.details}
                for i in report.issues if i.level != "INFO"
            ],
        }
        try:
            args.json.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n")
        except Exception as e:
            print(f"[cfi-check] ERROR: 无法写入 JSON 结果: {e}", file=sys.stderr)
            return 2
    # Exit codes: 0 = complete PASS, 1 = FAIL, 3 = INCOMPLETE, 2 = ERROR
    if status == "PASS":
        return 0
    if status == "FAIL":
        return 1
    return 3


if __name__ == "__main__":
    raise SystemExit(main())