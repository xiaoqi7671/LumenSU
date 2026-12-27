#!/usr/bin/env python3
"""Unit tests for tools/cfi_check.py (no compiler/kernel source needed)."""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import cfi_check as cc  # noqa: E402
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM  # noqa: E402


def disasm(hex_bytes: str, base: int = 0):
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    md.detail = True
    return list(md.disasm(bytes.fromhex(hex_bytes), base))


class FakeSym(dict):
    def __init__(self, name="", value=0, shndx=1):
        super().__init__(st_value=value, st_shndx=shndx)
        self.name = name


def fake_elf(insns, relocs=None):
    elf = object.__new__(cc.ModuleElf)
    elf._relocs = relocs or []
    elf.insns = insns
    elf.insn_index = {i.address: n for n, i in enumerate(insns)}
    return elf


class ReportStatusTests(unittest.TestCase):
    def test_four_states(self):
        self.assertEqual(cc.Report("k", pathlib.Path("x.ko")).status(), "PASS")
        r = cc.Report("k", pathlib.Path("x.ko"))
        r.info("i", "info only")
        self.assertEqual(r.status(), "PASS")
        r.warn("w", "cannot prove")
        self.assertEqual(r.status(), "INCOMPLETE")
        r.fail("f", "bad")
        self.assertEqual(r.status(), "FAIL")

    def test_incomplete_alias(self):
        r = cc.Report("k", pathlib.Path("x.ko"))
        r.incomplete("u", "unresolved")
        self.assertEqual(r.status(), "INCOMPLETE")
        self.assertEqual(len(r.warnings()), 1)


class ConditionTests(unittest.TestCase):
    def test_all_conditions(self):
        cases = [
            ("eq", 0, 1, 0, 0, True), ("ne", 0, 0, 0, 0, True),
            ("cs", 0, 0, 1, 0, True), ("hs", 0, 0, 1, 0, True),
            ("cc", 0, 0, 0, 0, True), ("lo", 0, 0, 0, 0, True),
            ("mi", 1, 0, 0, 0, True), ("pl", 0, 0, 0, 0, True),
            ("vs", 0, 0, 0, 1, True), ("vc", 0, 0, 0, 0, True),
            ("hi", 0, 0, 1, 0, True), ("hi", 1, 0, 1, 0, True), ("hi", 1, 0, 0, 0, False),
            ("ls", 1, 0, 0, 0, True), ("ls", 0, 1, 0, 0, True), ("ls", 0, 0, 1, 0, False),
            ("ge", 1, 0, 0, 1, True), ("lt", 1, 0, 0, 0, True),
            ("gt", 0, 1, 0, 0, False), ("gt", 0, 0, 0, 0, True), ("gt", 1, 0, 0, 1, True),
            ("gt", 1, 0, 0, 0, False),
            ("le", 1, 0, 0, 0, True), ("al", 1, 1, 1, 1, True),
            ("nv", 0, 0, 0, 0, False),
        ]
        for cond, n, z, c, v, expected in cases:
            with self.subTest(cond=cond, n=n, z=z, c=c, v=v):
                self.assertEqual(cc.LegacyCfiCheck._eval_cond(cond, n, z, c, v), expected)
        self.assertIsNone(cc.LegacyCfiCheck._eval_cond("xx", 0, 0, 0, 0))

    def test_emulator_unsigned_hi_condition_and_flags(self):
        # chk_hi: cmp x0,x1; b.hi fail; ret; fail: bl fail
        code = bytes.fromhex("1f0001eb48000054c0035fd600000094")
        em = cc.LegacyCfiCheck(code, 0x1000)
        self.assertEqual(em.check(2, 1), cc.CFI_FAIL)   # 2 > 1 unsigned
        self.assertEqual(em.check(1, 2), cc.CFI_PASS)   # 1 > 2 false
        self.assertEqual(em.check(1, 1), cc.CFI_PASS)   # Z=1 -> hi false

    def test_emulator_signed_lt_negative(self):
        # chk_lt: cmp x0,x1; b.lt fail; ret; fail: bl fail
        code = bytes.fromhex("1f0001eb4b000054c0035fd600000094")
        em = cc.LegacyCfiCheck(code, 0x1000)
        self.assertEqual(em.check(1, 2), cc.CFI_FAIL)
        self.assertEqual(em.check(2, 1), cc.CFI_PASS)
        # -1 < 1 signed: N=1,V=0 -> lt true -> failure path
        self.assertEqual(em.check(0xFFFFFFFFFFFFFFFF, 1), cc.CFI_FAIL)
        # 1 < -1 signed false
        self.assertEqual(em.check(1, 0xFFFFFFFFFFFFFFFF), cc.CFI_PASS)

    def test_emulator_unknown_instruction(self):
        # 0x00000000 is udf #0; unsupported must be UNKNOWN, not PASS or FAIL.
        em = cc.LegacyCfiCheck(bytes.fromhex("00000000"), 0x1000)
        self.assertEqual(em.check(0, 0), cc.CFI_UNKNOWN)

    def test_emulator_real_legacy_cfi_check_rejects_zero_typeid(self):
        data_dir = pathlib.Path(__file__).resolve().parent / "cfi-data" / "android12-5.10"
        if not (data_dir / "cfi_check.xz").is_file():
            self.skipTest("offline cfi-data not present")
        import json, lzma
        meta = json.loads((data_dir / "meta.json").read_text())
        code = lzma.decompress((data_dir / "cfi_check.xz").read_bytes())
        em = cc.LegacyCfiCheck(code, int(meta["__cfi_check_addr"], 16))
        self.assertEqual(em.check(0, 0), cc.CFI_FAIL)
        self.assertIn(em.check(0x1234, int(meta["__cfi_check_addr"], 16)), (cc.CFI_PASS, cc.CFI_FAIL))


class TraceImmTests(unittest.TestCase):
    def test_kcfi_sequence_from_clang(self):
        # ldur w16,[x8,#-4]; movk w17,#0x794; movk w17,#0x5,lsl#16;
        # cmp w16,w17; b.eq +8; brk #0x8228; blr x8
        insns = disasm("10c15fb891f28072b100a0721f02116b40000054004530d400013fd6", 0x1000)
        elf = fake_elf(insns)
        idx = [n for n, i in enumerate(insns) if i.mnemonic == "blr"][0]
        self.assertEqual(cc.trace_imm_before(elf, 0x1000, 3, "w17", bits=32), 0x00050794)
        hash_val, reason = cc.extract_kcfi_hash_before(elf, 0x1000, idx)
        self.assertEqual((hash_val, reason), (0x00050794, "ok"))

    def test_partial_movk_unresolved(self):
        # only the low 16-bit MOVK is present: upper 16 bits are unknown
        insns = disasm("10c15fb891f280721f02116b40000054004530d400013fd6", 0x1000)
        elf = fake_elf(insns)
        idx = [n for n, i in enumerate(insns) if i.mnemonic == "blr"][0]
        self.assertIsNone(cc.trace_imm_before(elf, 0x1000, 2, "w17", bits=32))
        hash_val, reason = cc.extract_kcfi_hash_before(elf, 0x1000, idx)
        self.assertIsNone(hash_val)
        self.assertEqual(reason, "incomplete")

    def test_movz_mov_movn_movk(self):
        # movz w17,#0x1234; movk w17,#0xabcd,lsl#16
        insns = disasm("91468252b179b5721f02116b", 0x1000)
        elf = fake_elf(insns)
        self.assertEqual(cc.trace_imm_before(elf, 0x1000, 2, "w17", bits=32), 0xABCD1234)

    def test_no_kcfi_prefix_unprotected(self):
        insns = disasm("00013fd6", 0x1000)  # blr x8
        elf = fake_elf(insns)
        hash_val, reason = cc.extract_kcfi_hash_before(elf, 0x1000, 0)
        self.assertIsNone(hash_val)
        self.assertEqual(reason, "unprotected")


class RelocPairTests(unittest.TestCase):
    # adrp x8, 0x0 (0x90000008); add x8,x8,#0 (0x91000108); ldr x8,[x8] (0xf9400108)
    # adrp x8, 0x0 (0x90000008); ldr x8,[x8] (0xf9400108); ret
    HEX = "0800009008010091080140f908000090080140f9c0035fd6"

    def test_adrp_add_requires_relocations(self):
        elf = fake_elf(disasm(self.HEX, 0x1000))
        self.assertIsNone(elf.reloc_address_pair("x8", 1))

    def test_adrp_add_exact_relocation(self):
        insns = disasm(self.HEX, 0x1000)
        sec = FakeSym("", 0, 3)
        elf = fake_elf(insns, [
            (".rela.text", 0x1000, 275, sec, 0),
            (".rela.text", 0x1004, 277, sec, 0x20),
        ])
        taddr, sym, rels = elf.reloc_address_pair("x8", 1)
        self.assertEqual(taddr, 0x20)
        self.assertIsNone(sym)
        self.assertEqual({r[1] for r in rels}, {275, 277})

    def test_adrp_ldr_abs_lo12(self):
        insns = disasm(self.HEX, 0x1000)
        sec = FakeSym("", 0, 3)
        elf = fake_elf(insns, [
            (".rela.text", 0x100C, 276, sec, 0),
            (".rela.text", 0x1010, 286, sec, 0x8),
        ])
        taddr, sym, rels = elf.reloc_address_pair("x8", 4)
        self.assertEqual(taddr, 0x8)
        self.assertIsNone(sym)

    def test_got_pair_not_static(self):
        insns = disasm(self.HEX, 0x1000)
        sec = FakeSym("", 0, 3)
        elf = fake_elf(insns, [
            (".rela.text", 0x1000, 311, sec, 0),
            (".rela.text", 0x1004, 312, sec, 0),
        ])
        self.assertIsNone(elf.reloc_address_pair("x8", 1))

    def test_mismatched_sections_rejected(self):
        insns = disasm(self.HEX, 0x1000)
        page_sym = FakeSym("", 0, 3)
        lo_sym = FakeSym("", 0, 4)
        elf = fake_elf(insns, [
            (".rela.text", 0x1000, 275, page_sym, 0),
            (".rela.text", 0x1004, 277, lo_sym, 0x20),
        ])
        self.assertIsNone(elf.reloc_address_pair("x8", 1))


if __name__ == "__main__":
    unittest.main()
