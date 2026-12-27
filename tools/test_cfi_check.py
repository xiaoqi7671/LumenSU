#!/usr/bin/env python3
"""Unit tests for tools/cfi_check.py (no compiler/kernel source needed)."""
import pathlib
import sys
import unittest
from unittest import mock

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

    def test_movn_alias_with_movk(self):
        # mov w17, #-2 (MOVN alias); movk w17, #0xabcd, lsl #16
        insns = disasm("31008012b179b572", 0x1000)
        elf = fake_elf(insns)
        self.assertEqual(cc.trace_imm_before(elf, 0x1000, 2, "w17", bits=32), 0xABCDFFFE)

    def test_movk_duplicate_lane_latest_wins_with_movz(self):
        # mov w17,#0x1234; movk low #0x1111; movk low #0xaaaa;
        # movk high #0x2222; movk high #0xbbbb
        insns = disasm("9146825231228272515595725144a4727177b772", 0x1000)
        elf = fake_elf(insns)
        self.assertEqual(cc.trace_imm_before(elf, 0x1000, 5, "w17", bits=32), 0xBBBBAAAA)

    def test_movk_only_duplicate_lane_latest_wins(self):
        # movk low #0x1111; movk low #0xaaaa; movk high #0x2222; movk high #0xbbbb
        insns = disasm("31228272515595725144a4727177b772", 0x1000)
        elf = fake_elf(insns)
        self.assertEqual(cc.trace_imm_before(elf, 0x1000, 4, "w17", bits=32), 0xBBBBAAAA)

    def test_movz_partial_movk_override_preserves_other_lane(self):
        # movz w17,#0xffff,lsl#16 (Capstone prints as mov alias); movk low #0x1234
        insns = disasm("f1ffbf5291468272", 0x1000)
        elf = fake_elf(insns)
        self.assertEqual(cc.trace_imm_before(elf, 0x1000, 2, "w17", bits=32), 0xFFFF1234)

    def test_movn_partial_movk_override_preserves_other_lane(self):
        # movn w17,#0x1234,lsl#16 (Capstone prints as mov alias); movk low #0xabcd
        insns = disasm("9146a212b1799572", 0x1000)
        elf = fake_elf(insns)
        self.assertEqual(cc.trace_imm_before(elf, 0x1000, 2, "w17", bits=32), 0xEDCBABCD)

    def test_kcfi_tail_br_supported(self):
        # Same strict sequence ending in br x8 instead of blr x8.
        insns = disasm("10c15fb891f28072b100a0721f02116b40000054004530d400011fd6", 0x1000)
        elf = fake_elf(insns)
        idx = [n for n, i in enumerate(insns) if i.mnemonic == "br"][0]
        self.assertEqual(cc.extract_kcfi_hash_before(elf, 0x1000, idx), (0x00050794, "ok"))

    def test_kcfi_brk_encodes_target_register(self):
        # Target x9: trap immediate must be 0x8229 (0x8220 + 9).
        good = disasm("30c15fb891f28072b100a0721f02116b40000054204530d420013fd6", 0x1000)
        bad = disasm("30c15fb891f28072b100a0721f02116b40000054004530d420013fd6", 0x1000)
        good_idx = [n for n, i in enumerate(good) if i.mnemonic == "blr"][0]
        bad_idx = [n for n, i in enumerate(bad) if i.mnemonic == "blr"][0]
        self.assertEqual(cc.extract_kcfi_hash_before(fake_elf(good), 0x1000, good_idx),
                         (0x00050794, "ok"))
        self.assertEqual(cc.extract_kcfi_hash_before(fake_elf(bad), 0x1000, bad_idx),
                         (None, "incomplete"))

    def test_kcfi_malformed_sequences_incomplete(self):
        ok = "10c15fb891f28072b100a0721f02116b40000054004530d400013fd6"
        variants = {
            "wrong_brk_imm": "10c15fb891f28072b100a0721f02116b40000054204530d400013fd6",
            "wrong_load_disp": "10815fb891f28072b100a0721f02116b40000054004530d400013fd6",
            "wrong_load_reg": "32c15fb891f28072b100a0721f02116b40000054004530d400013fd6",
            "wrong_load_base": "30c15fb891f28072b100a0721f02116b40000054004530d400013fd6",
            "cmp_unrelated_reg": "10c15fb891f28072b100a0725f02116b40000054004530d400013fd6",
            "branch_targets_brk": "10c15fb891f28072b100a0721f02116b20000054004530d400013fd6",
            "wrong_cond": "10c15fb891f28072b100a0721f02116b41000054004530d400013fd6",
        }
        self.assertEqual(cc.extract_kcfi_hash_before(
            fake_elf(disasm(ok, 0x1000)), 0x1000, 6), (0x00050794, "ok"))
        for name, code in variants.items():
            with self.subTest(case=name):
                insns = disasm(code, 0x1000)
                idx = [n for n, i in enumerate(insns) if i.mnemonic in ("blr", "br")][0]
                hash_val, reason = cc.extract_kcfi_hash_before(fake_elf(insns), 0x1000, idx)
                self.assertIsNone(hash_val)
                self.assertEqual(reason, "incomplete")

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



class StubEmulator:
    def __init__(self, result):
        self.result = result

    def check(self, typeid, target):
        return self.result


class LegacyHandlerTests(unittest.TestCase):
    # mov x1, x20; bl __cfi_slowpath; blr x20
    LEGACY_SEQ = "e10314aa0000009480023fd6"

    def _legacy_elf(self, prov, emulator_result=cc.CFI_PASS, symbols=None, insn_hex=None):
        from types import SimpleNamespace
        from unittest import mock

        insn_list = disasm(insn_hex or self.LEGACY_SEQ, 0x1000)

        class Elf:
            symbols_by_name = {"__cfi_slowpath": [object()]}
            insns = insn_list
            insn_index = {i.address: n for n, i in enumerate(insn_list)}
            text_addr = 0
            text_size = 0x100

            def relocations(self):
                return [(".rela.text", 0x1004, 283, SimpleNamespace(name="__cfi_slowpath"), 0)]

            def function_for(self, addr):
                return (0x1000, 0x1020, "func")

            def symbol_at(self, addr):
                return "static_target"

        elf = Elf()
        report = cc.Report("kmi", pathlib.Path("x.ko"))
        with mock.patch.object(cc, "trace_reg", return_value=prov), \
             mock.patch.object(cc, "extract_typeid_before", return_value=0x1234):
            cc.handle_legacy(elf, {}, symbols or {}, report, StubEmulator(emulator_result))
        return report

    def test_static_target_pass(self):
        report = self._legacy_elf(cc.Prov("static_addr", static_addr=0x20), cc.CFI_PASS)
        self.assertEqual(report.status(), "PASS")

    def test_static_target_fail(self):
        report = self._legacy_elf(cc.Prov("static_addr", static_addr=0x20), cc.CFI_FAIL)
        self.assertEqual(report.status(), "FAIL")
        self.assertIn("legacy_static_target_fail", [i.code for i in report.failures()])

    def test_static_target_unknown_incomplete(self):
        report = self._legacy_elf(cc.Prov("static_addr", static_addr=0x20), cc.CFI_UNKNOWN)
        self.assertEqual(report.status(), "INCOMPLETE")

    def test_runtime_load_protected_passes(self):
        report = self._legacy_elf(cc.Prov("load"))
        self.assertEqual(report.status(), "PASS")
        self.assertFalse(report.warnings())

    def test_unprotected_legacy_site_incomplete(self):
        # slowpath call is followed by ret instead of the indirect branch
        report = self._legacy_elf(cc.Prov("load"), insn_hex="e10314aa00000094c0035fd6")
        self.assertEqual(report.status(), "INCOMPLETE")
        self.assertIn("legacy_unprotected_call_site", [i.code for i in report.warnings()])

    def test_legacy_branch_register_mismatch_incomplete(self):
        # slowpath checks x20, but branch calls x8
        report = self._legacy_elf(cc.Prov("load"), insn_hex="e10314aa0000009400013fd6")
        self.assertEqual(report.status(), "INCOMPLETE")
        self.assertIn("legacy_unprotected_call_site", [i.code for i in report.warnings()])

    def test_resolver_symbol_not_in_map_incomplete(self):
        prov = cc.Prov("resolver_call", call_symbol="find_kernel_symbol_exact", string="missing_symbol")
        report = self._legacy_elf(prov, symbols={})
        self.assertEqual(report.status(), "INCOMPLETE")
        self.assertIn("legacy_symbol_not_in_system_map", [i.code for i in report.warnings()])

    def test_kallsyms_raw_call_fail(self):
        prov = cc.Prov("resolver_call", call_symbol="find_kernel_symbol_exact", string="kernel_sym")
        report = self._legacy_elf(prov, cc.CFI_FAIL, symbols={"kernel_sym": [(0x2000, "T", "--------")]})
        self.assertEqual(report.status(), "FAIL")
        self.assertIn("legacy_raw_kallsyms_call", [i.code for i in report.failures()])

    def test_no_slowpath_fail(self):
        from types import SimpleNamespace

        class Elf:
            symbols_by_name = {}
            relocations = lambda self: []
            function_for = lambda self, addr: None
            symbol_at = lambda self, addr: None

        report = cc.Report("kmi", pathlib.Path("x.ko"))
        cc.handle_legacy(Elf(), {}, {}, report, StubEmulator(cc.CFI_PASS))
        self.assertEqual(report.status(), "FAIL")
        self.assertIn("legacy_no_slowpath", [i.code for i in report.failures()])

    def test_site_outside_function_incomplete(self):
        from types import SimpleNamespace

        class Elf:
            symbols_by_name = {"__cfi_slowpath": [object()]}
            insn_index = {}

            def relocations(self):
                return [(".rela.text", 0x1000, 283, SimpleNamespace(name="__cfi_slowpath"), 0)]

            def function_for(self, addr):
                return None

        report = cc.Report("kmi", pathlib.Path("x.ko"))
        cc.handle_legacy(Elf(), {}, {}, report, StubEmulator(cc.CFI_PASS))
        self.assertEqual(report.status(), "INCOMPLETE")
        self.assertIn("legacy_site_outside_function", [i.code for i in report.warnings()])


class KcfiHandlerTests(unittest.TestCase):
    def _kcfi_report(self, prov, hash_val=0x12345678, data_blob=b"\x78\x56\x34\x12"):
        from types import SimpleNamespace
        from unittest import mock

        insn_list = disasm("00013fd6", 0x1000)  # blr x8

        class Elf:
            symbols_by_name = {"__kcfi_typeid_f": [object()]}
            insns = insn_list
            text_addr = 0
            text_size = 0x100
            text_data = data_blob

            def function_for(self, addr):
                return (0x1000, 0x1010, "f")

            def symbol_at(self, addr):
                return "target"

        report = cc.Report("kmi", pathlib.Path("x.ko"))
        with mock.patch.object(cc, "extract_kcfi_hash_before", return_value=(hash_val, "ok")), \
             mock.patch.object(cc, "trace_reg", return_value=prov):
            cc.handle_kcfi(Elf(), {}, {}, report, raw_leaf_specs=())
        return report

    def test_zero_sites_incomplete(self):
        class Elf:
            symbols_by_name = {"__kcfi_typeid_f": [object()]}
            insns = []

        report = cc.Report("kmi", pathlib.Path("x.ko"))
        cc.handle_kcfi(Elf(), {}, {}, report, raw_leaf_specs=())
        self.assertEqual(report.status(), "INCOMPLETE")
        self.assertIn("kcfi_no_check_sites", [i.code for i in report.warnings()])

    def test_unprotected_branch_incomplete(self):
        insn_list = disasm("00013fd6", 0x1000)
        class Elf:
            symbols_by_name = {"__kcfi_typeid_f": [object()]}
            insns = insn_list
            def function_for(self, addr):
                return (0x1000, 0x1010, "f")

        report = cc.Report("kmi", pathlib.Path("x.ko"))
        cc.handle_kcfi(Elf(), {}, {}, report, raw_leaf_specs=())
        self.assertEqual(report.status(), "INCOMPLETE")
        self.assertIn("kcfi_unprotected_indirect_branch", [i.code for i in report.warnings()])

    def test_dynamic_load_protected_passes(self):
        report = self._kcfi_report(cc.Prov("load"))
        self.assertEqual(report.status(), "PASS")
        self.assertFalse(report.warnings())

    def test_unprotected_dynamic_load_incomplete(self):
        # ldr x8, [x8]; blr x8 without the KCFI check prefix
        insn_list = disasm("080140f900013fd6", 0x1000)

        class Elf:
            symbols_by_name = {"__kcfi_typeid_f": [object()]}
            insns = insn_list

            def function_for(self, addr):
                return (0x1000, 0x1010, "f")

        report = cc.Report("kmi", pathlib.Path("x.ko"))
        cc.handle_kcfi(Elf(), {}, {}, report, raw_leaf_specs=())
        self.assertEqual(report.status(), "INCOMPLETE")
        self.assertIn("kcfi_unprotected_indirect_branch", [i.code for i in report.warnings()])

    def test_static_target_prefix_pass(self):
        report = self._kcfi_report(
            cc.Prov("static_addr", static_addr=4),
            hash_val=0x12345678,
            data_blob=bytes.fromhex("78563412") + b"\x00" * 8,
        )
        self.assertEqual(report.status(), "PASS")

    def test_malformed_kcfi_prefix_never_pass(self):
        ok = "10c15fb891f28072b100a0721f02116b40000054004530d400013fd6"
        variants = {
            "wrong_brk_imm": "10c15fb891f28072b100a0721f02116b40000054204530d400013fd6",
            "wrong_load_disp": "10815fb891f28072b100a0721f02116b40000054004530d400013fd6",
            "wrong_load_reg": "32c15fb891f28072b100a0721f02116b40000054004530d400013fd6",
            "wrong_load_base": "30c15fb891f28072b100a0721f02116b40000054004530d400013fd6",
            "cmp_unrelated_reg": "10c15fb891f28072b100a0725f02116b40000054004530d400013fd6",
            "branch_targets_brk": "10c15fb891f28072b100a0721f02116b20000054004530d400013fd6",
            "wrong_cond": "10c15fb891f28072b100a0721f02116b41000054004530d400013fd6",
        }
        for name, code in variants.items():
            with self.subTest(case=name):
                insn_list = disasm(code, 0x1000)

                class Elf:
                    symbols_by_name = {"__kcfi_typeid_f": [object()]}
                    insns = insn_list
                    text_addr = 0
                    text_size = 0x100

                    def function_for(self, addr):
                        return (0x1000, 0x1100, "f")

                report = cc.Report("kmi", pathlib.Path("x.ko"))
                cc.handle_kcfi(Elf(), {}, {}, report, raw_leaf_specs=())
                self.assertEqual(report.status(), "INCOMPLETE")
                self.assertIn("kcfi_unresolved_hash", [i.code for i in report.warnings()])

    def test_unprotected_branch_never_pass(self):
        insn_list = disasm("00013fd6", 0x1000)

        class Elf:
            symbols_by_name = {"__kcfi_typeid_f": [object()]}
            insns = insn_list

            def function_for(self, addr):
                return (0x1000, 0x1010, "f")

        report = cc.Report("kmi", pathlib.Path("x.ko"))
        cc.handle_kcfi(Elf(), {}, {}, report, raw_leaf_specs=())
        self.assertEqual(report.status(), "INCOMPLETE")

    def test_static_target_prefix_mismatch_fail(self):
        report = self._kcfi_report(
            cc.Prov("static_addr", static_addr=4),
            hash_val=0x12345678,
            data_blob=b"\x00" * 12,
        )
        self.assertEqual(report.status(), "FAIL")
        self.assertIn("kcfi_static_mismatch", [i.code for i in report.failures()])


class GateDetectionTests(unittest.TestCase):
    def test_renamed_runtime_code_literal_fails(self):
        class Sec:
            name = ".rodata"
            def __getitem__(self, key):
                return "SHT_PROGBITS"
            def data(self):
                return b"module_alloc\x00set_memory_x\x00"

        class Elf:
            symbols_by_name = {}
            sections = [Sec()]

        report = cc.Report("kmi", pathlib.Path("x.ko"))
        cc.detect_permanent_gates(Elf(), {"cfi_mode": "legacy", "cfi_enforced": True}, report)
        self.assertEqual(report.status(), "FAIL")
        self.assertIn("permanent_gate_runtime_code", [i.code for i in report.failures()])

    def test_gate_symbol_fails(self):
        class Elf:
            symbols_by_name = {"ksu_permanent_gate_create": [object()]}
            sections = []

        report = cc.Report("kmi", pathlib.Path("x.ko"))
        cc.detect_permanent_gates(Elf(), {"cfi_mode": "kcfi", "cfi_enforced": True}, report)
        self.assertEqual(report.status(), "FAIL")
        self.assertIn("permanent_gate_cfi_incompatible", [i.code for i in report.failures()])

    def test_raw_relocation_pointer_fails(self):
        class Sec:
            name = ".rela.data"
        class Sym(dict):
            name = "my_func"
        sym = Sym(st_shndx=1, st_value=0x10, st_info={"type": "STT_FUNC"})

        class Elf:
            text_index = 1
            text_addr = 0
            text_size = 0x100
            all_symbols_at_addr = {0x10: [("my_func", "STT_FUNC")]}
            symbols_by_name = {"my_func": [{"st_info": {"type": "STT_FUNC"}}]}
            def relocations(self):
                return [(".rela.data", 0, 257, sym, 0)]

        report = cc.Report("kmi", pathlib.Path("x.ko"))
        cc.check_legacy_relocations(Elf(), report)
        self.assertEqual(report.status(), "FAIL")
        self.assertIn("legacy_non_cfi_jt_pointer", [i.code for i in report.failures()])

    def test_cfi_jt_relocation_passes(self):
        class Sym(dict):
            name = "my_func.cfi_jt"
        sym = Sym(st_shndx=1, st_value=0x10, st_info={"type": "STT_FUNC"})

        class Elf:
            text_index = 1
            text_addr = 0
            text_size = 0x100
            all_symbols_at_addr = {0x10: [("my_func.cfi_jt", "STT_FUNC")]}
            symbols_by_name = {"my_func.cfi_jt": [{"st_info": {"type": "STT_FUNC"}}]}
            def relocations(self):
                return [(".rela.data", 0, 257, sym, 0)]

        report = cc.Report("kmi", pathlib.Path("x.ko"))
        cc.check_legacy_relocations(Elf(), report)
        self.assertEqual(report.status(), "PASS")


class LegacyTargetRangeTests(unittest.TestCase):
    def test_static_target_outside_module_text_fails(self):
        from types import SimpleNamespace
        from unittest import mock

        legacy_insns = disasm("e10314aa0000009480023fd6", 0x1000)

        class Elf:
            symbols_by_name = {"__cfi_slowpath": [object()]}
            insns = legacy_insns
            insn_index = {i.address: n for n, i in enumerate(legacy_insns)}
            text_addr = 0x2000
            text_size = 0x100

            def relocations(self):
                return [(".rela.text", 0x1004, 283, SimpleNamespace(name="__cfi_slowpath"), 0)]

            def function_for(self, addr):
                return (0x1000, 0x1020, "func")

            def symbol_at(self, addr):
                return "outside"

        report = cc.Report("kmi", pathlib.Path("x.ko"))
        with mock.patch.object(cc, "trace_reg", return_value=cc.Prov("static_addr", static_addr=0x1234)), \
             mock.patch.object(cc, "extract_typeid_before", return_value=0x1234):
            cc.handle_legacy(Elf(), {}, {}, report, StubEmulator(cc.CFI_PASS))
        self.assertEqual(report.status(), "FAIL")
        self.assertIn("legacy_static_target_outside_text", [i.code for i in report.failures()])


class RawLeafWhitelistTests(unittest.TestCase):
    """Exact raw-leaf whitelist and structure validation tests."""

    RAW_CALLER = "10c15fb891f28072b100a0721f02116b40000054004530d400013fd6"

    class FuncSym(dict):
        def __init__(self, name, value, size):
            super().__init__(
                st_value=value,
                st_size=size,
                st_shndx=1,
                st_info={"type": "STT_FUNC"},
            )
            self.name = name

    def _build(self, include_raw=True, include_inline=False, include_extra=False, break_open=False,
               open_hex=None, show_hex=None, syscall_hex=None,
               syscall_reloc_symbol="ksu_syscall_table"):
        if open_hex is None:
            open_hex = "00013fd6" if break_open else "40001fd6"
        if show_hex is None:
            show_hex = "40003fd6"
        if syscall_hex is None:
            syscall_hex = "08000090" + "080140f9" + "08d960f8" + "e00301aa" + "00011fd6"
        segments = [(0x300, self.RAW_CALLER)]
        if include_raw:
            segments.append((0x100, open_hex))
            segments.append((0x110, show_hex))
            segments.append((0x200, syscall_hex))
        if include_inline:
            segments.append((0x500, "1f2003d5" * 8 + "40003fd6"))
        if include_extra:
            segments.append((0x400, "1f2003d5" * 8 + "080140f9" + "00013fd6"))

        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        md.detail = True
        insns = []
        for addr, hex_bytes in segments:
            insns.extend(md.disasm(bytes.fromhex(hex_bytes), addr))
        insns.sort(key=lambda i: i.address)
        relocs = []
        if include_raw:
            relocs = [
                (".rela.text", 0x200, 275, self.FuncSym(syscall_reloc_symbol, 0, 1), 0),
                (".rela.text", 0x204, 286, self.FuncSym(syscall_reloc_symbol, 0, 1), 0),
            ]
        open_size = len(bytes.fromhex(open_hex))
        show_size = len(bytes.fromhex(show_hex))
        syscall_size = len(bytes.fromhex(syscall_hex))
        ranges = [(0x300, 0x31c, "caller")]
        if include_raw:
            ranges += [
                (0x100, 0x100 + open_size, "ksu_raw_call_orig_open"),
                (0x110, 0x110 + show_size, "ksu_raw_call_orig_show"),
                (0x200, 0x200 + syscall_size, "ksu_raw_call_orig_syscall"),
            ]
        if include_inline:
            ranges.append((0x500, 0x524, "caller_inlined"))
        if include_extra:
            ranges.append((0x400, 0x428, "extra"))

        symbols = {"__kcfi_typeid_f": [object()]}
        if include_raw:
            symbols.update({
                "ksu_raw_call_orig_open": [self.FuncSym("ksu_raw_call_orig_open", 0x100, open_size)],
                "ksu_raw_call_orig_show": [self.FuncSym("ksu_raw_call_orig_show", 0x110, show_size)],
                "ksu_raw_call_orig_syscall": [self.FuncSym("ksu_raw_call_orig_syscall", 0x200, syscall_size)],
            })

        elf = fake_elf(insns, relocs)
        elf.symbols_by_name = symbols
        elf.text_addr = 0
        elf.text_size = 0x600
        elf.text_data = b""
        elf.insn_by_addr = {i.address: i for i in insns}
        elf.function_for = lambda addr: next(
            ((start, end, name) for start, end, name in ranges if start <= addr < end),
            None,
        )
        return elf

    def _run(self, elf, specs=cc.RAW_LEAF_SPECS):
        report = cc.Report("kmi", pathlib.Path("x.ko"))
        cc.handle_kcfi(elf, {}, {}, report, raw_leaf_specs=specs)
        return report

    def test_exact_raw_leaf_whitelist_passes(self):
        report = self._run(self._build())
        self.assertEqual(report.status(), "PASS")
        self.assertFalse(report.warnings())

    def test_missing_whitelist_symbol_incomplete(self):
        # Raw leaves were inlined away, so the exact symbols no longer exist.
        report = self._run(self._build(include_raw=False))
        self.assertEqual(report.status(), "INCOMPLETE")
        missing = [i for i in report.warnings() if i.code == "kcfi_whitelisted_symbol_missing"]
        self.assertEqual(len(missing), 3)

    def test_inlined_raw_leaf_is_unprotected(self):
        report = self._run(self._build(include_raw=False, include_inline=True))
        self.assertEqual(report.status(), "INCOMPLETE")
        unprotected = [i for i in report.warnings() if i.code == "kcfi_unprotected_indirect_branch"]
        self.assertEqual(len(unprotected), 1)
        self.assertEqual(unprotected[0].details.get("function"), "caller_inlined")

    def test_new_unprotected_call_outside_whitelist_fails_incomplete(self):
        report = self._run(self._build(include_extra=True))
        self.assertEqual(report.status(), "INCOMPLETE")
        unprotected = [i for i in report.warnings() if i.code == "kcfi_unprotected_indirect_branch"]
        self.assertEqual(len(unprotected), 1)
        self.assertEqual(unprotected[0].details.get("function"), "extra")

    def test_whitelist_structure_mismatch_incomplete(self):
        report = self._run(self._build(break_open=True))
        self.assertEqual(report.status(), "INCOMPLETE")
        mismatch = [i for i in report.warnings() if i.code == "kcfi_raw_leaf_structure_mismatch"]
        self.assertTrue(any(i.details.get("symbol") == "ksu_raw_call_orig_open" for i in mismatch))

    def _mismatch_symbols(self, report):
        return {
            i.details.get("symbol")
            for i in report.warnings()
            if i.code == "kcfi_raw_leaf_structure_mismatch"
        }

    def test_open_entry_arg_overwritten_rejected(self):
        # mov x2, x3; br x2: entry orig (x2) is overwritten before the branch.
        report = self._run(self._build(open_hex="e20303aa40001fd6"))
        self.assertEqual(report.status(), "INCOMPLETE")
        self.assertIn("ksu_raw_call_orig_open", self._mismatch_symbols(report))

    def test_show_entry_arg_overwritten_rejected(self):
        # mov x2, x3; blr x2: entry orig (x2) is overwritten before the branch.
        report = self._run(self._build(show_hex="e20303aa40003fd6"))
        self.assertEqual(report.status(), "INCOMPLETE")
        self.assertIn("ksu_raw_call_orig_show", self._mismatch_symbols(report))

    def test_open_entry_arg_alias_preserved_passes(self):
        # mov x9, x2; br x9: alias still holds the unmodified entry argument.
        report = self._run(self._build(open_hex="e90302aa20011fd6"))
        self.assertEqual(report.status(), "PASS")
        self.assertFalse(report.warnings())

    def test_syscall_target_not_from_required_table_rejected(self):
        report = self._run(self._build(syscall_reloc_symbol="other_syscall_table"))
        self.assertEqual(report.status(), "INCOMPLETE")
        self.assertIn("ksu_raw_call_orig_syscall", self._mismatch_symbols(report))

    def test_syscall_table_load_overwritten_rejected(self):
        # ... ldr x8, [x8, w0, sxtw #3]; mov x8, x9; blr x8
        report = self._run(self._build(
            syscall_hex="08000090" + "080140f9" + "08d960f8" + "e80309aa" + "00013fd6"
        ))
        self.assertEqual(report.status(), "INCOMPLETE")
        self.assertIn("ksu_raw_call_orig_syscall", self._mismatch_symbols(report))

    def test_syscall_branch_other_register_rejected(self):
        # target loaded into x8, but branch uses an unrelated x9.
        report = self._run(self._build(
            syscall_hex="08000090" + "080140f9" + "08d960f8" + "e00301aa" + "20011fd6"
        ))
        self.assertEqual(report.status(), "INCOMPLETE")
        self.assertIn("ksu_raw_call_orig_syscall", self._mismatch_symbols(report))

    def test_syscall_table_load_alias_preserved_passes(self):
        # ... ldr x8, [...]; mov x9, x8; br x9: same loaded value in alias x9.
        report = self._run(self._build(
            syscall_hex="08000090" + "080140f9" + "08d960f8" + "e00301aa" + "e90308aa" + "20013fd6"
        ))
        self.assertEqual(report.status(), "PASS")
        self.assertFalse(report.warnings())


class LegacySpillSlotTests(unittest.TestCase):
    """Legacy stack-slot alias proof must reject overwritten slots."""

    @staticmethod
    def _verify(hex_bytes):
        from unittest import mock

        insns = disasm(hex_bytes, 0x1000)
        call_addr = next(i.address for i in insns if i.mnemonic == "bl")
        end = 0x1000 + len(bytes.fromhex(hex_bytes))

        class Elf:
            pass

        elf = Elf()
        elf.insns = insns
        elf.insn_index = {i.address: n for n, i in enumerate(insns)}
        with mock.patch.object(cc, "extract_typeid_before", return_value=0x1234):
            return cc.verify_legacy_slowpath_site(elf, 0x1000, end, call_addr)

    def test_saved_and_reloaded_slot_accepted(self):
        # str x8,[sp,#0x10]; mov x1,x8; bl; ldr x8,[sp,#0x10]; blr x8
        hex_bytes = "e80b00f9" + "e10308aa" + "00000094" + "e80b40f9" + "00013fd6"
        ok, reason, _typeid, _branch, _target = self._verify(hex_bytes)
        self.assertTrue(ok, reason)

    def test_slot_overwritten_before_slowpath_rejected(self):
        # str x8; mov x9,x10; str x9; mov x1,x8; bl; ldr x8; blr x8
        hex_bytes = (
            "e80b00f9" + "e9030aaa" + "e90b00f9" + "e10308aa" +
            "00000094" + "e80b40f9" + "00013fd6"
        )
        ok, reason, _typeid, _branch, _target = self._verify(hex_bytes)
        self.assertFalse(ok)
        self.assertIn("branch_register_mismatch", reason)

    def test_slot_overwritten_after_slowpath_rejected(self):
        # str x8; mov x1,x8; bl; mov x9,x10; str x9; ldr x8; blr x8
        hex_bytes = (
            "e80b00f9" + "e10308aa" + "00000094" + "e9030aaa" +
            "e90b00f9" + "e80b40f9" + "00013fd6"
        )
        ok, reason, _typeid, _branch, _target = self._verify(hex_bytes)
        self.assertFalse(ok)
        self.assertIn("branch_register_mismatch", reason)


class LocalJumpTableTests(unittest.TestCase):
    # cmp x8,#3; b.hi 0x1030 (default ret); adrp x9(table reloc); add x9;
    # adr x10,0x1020; ldrb w11,[x9,x8]; add x10,x10,x11,lsl#2; br x10;
    # 4 nops; ret
    SWITCH_HEX = (
        "1f0d00f1" + "68010054" + "09000090" + "29010091" +
        "8a000010" + "2b696838" + "4a090b8b" + "40011fd6" +
        "1f2003d5" * 4 + "c0035fd6"
    )
    # cmp w8 only checks the low 32 bits, while [x9,x8] uses full 64-bit x8.
    CMP_W_FULL_X_HEX = SWITCH_HEX.replace("1f0d00f1", "1f0d0071", 1)
    # Explicit UXTW makes the 32-bit compare and zero-extended index agree.
    CMP_W_UXTW_HEX = CMP_W_FULL_X_HEX.replace("2b696838", "2b496838", 1)
    # Preceding 32-bit write (sub w8, w8, #1) zero-extends x8 before comparison.
    ZERO_EXT_SWITCH_HEX = "08050051" + CMP_W_FULL_X_HEX
    # Unknown/sign extension mode must not be recognized.
    SXTX_EXT_HEX = SWITCH_HEX.replace("2b696838", "2be96838", 1)
    # Same dispatch, but index x8 is overwritten after cmp and before the load.
    INDEX_OVERWRITE_HEX = (
        "1f0d0071" + "68010054" + "e803092a" + "09000090" + "29010091" +
        "8a000010" + "2b696838" + "4a090b8b" + "40011fd6" +
        "1f2003d5" * 4 + "c0035fd6"
    )
    # W/X alias: mov x8, x9 after cmp x8 overwrites the 64-bit index register.
    ALIAS_X_WRITE_HEX = (
        "1f0d00f1" + "68010054" + "e80309aa" + "09000090" + "29010091" +
        "8a000010" + "2b696838" + "4a090b8b" + "40011fd6" +
        "1f2003d5" * 4 + "c0035fd6"
    )
    # Function entry branches directly to the dispatch br, bypassing the guard.
    BYPASS_GUARD_HEX = "09000014" + "1f2003d5" + SWITCH_HEX
    # Unknown indirect branch before the guard prevents proving dominance.
    UNKNOWN_INDIRECT_HEX = "20011fd6" + "1f2003d5" + SWITCH_HEX
    # Without cmp/b.hi bound guard.
    NO_GUARD_HEX = (
        "09000090" + "29010091" + "8a000010" + "2b696838" +
        "4a090b8b" + "40011fd6" + "1f2003d5" * 4 + "c0035fd6"
    )
    # sub w8 -> bl/blr -> cmp w8 + [x9,x8]: calls clobber caller-saved x8.
    ZERO_EXT_BL_HEX = "08050051" + "01000094" + CMP_W_FULL_X_HEX
    ZERO_EXT_BLR_HEX = "08050051" + "20013fd6" + CMP_W_FULL_X_HEX
    # cbz skips sub w8 and merges directly at cmp with unknown x8 state.
    BRANCH_BYPASS_ZERO_EXT_HEX = "400000b4" + ZERO_EXT_SWITCH_HEX
    # Default path branches back to the dispatch br at 0x101c.
    DEFAULT_REENTER_HEX = SWITCH_HEX[:-8] + "fbffff17"
    # Default path hits an unknown indirect branch.
    DEFAULT_UNKNOWN_BR_HEX = SWITCH_HEX[:-8] + "20011fd6"
    # Entry branches to an address inside the function range but not decoded.
    UNDECODED_INTERNAL_HEX = "10000014" + "1f2003d5" + SWITCH_HEX
    # Load width / index shift variants.
    LDR_W_HEX = SWITCH_HEX.replace("2b696838", "2b7968b8", 1)   # ldr w11,[x9,x8,lsl#2]
    LDR_X_HEX = SWITCH_HEX.replace("2b696838", "2b7968f8", 1)   # ldr x11,[x9,x8,lsl#3]
    LDRSW_HEX = SWITCH_HEX.replace("2b696838", "2b79a8b8", 1)   # ldrsw x11,[x9,x8,lsl#2]
    LDR_W_SHIFT0_HEX = SWITCH_HEX.replace("2b696838", "2b6968b8", 1)  # ldr w11,[x9,x8]
    # Signed load width/extension variants.
    LDRSB_W_HEX = SWITCH_HEX.replace("2b696838", "2b69e838", 1)
    LDRSB_X_HEX = SWITCH_HEX.replace("2b696838", "2b69a838", 1)
    LDRSH_W_HEX = SWITCH_HEX.replace("2b696838", "2b79e878", 1)  # lsl #1
    LDRSH_X_HEX = SWITCH_HEX.replace("2b696838", "2b79a878", 1)  # lsl #1
    LDR_W_LOAD_HEX = SWITCH_HEX.replace("2b696838", "2b7968b8", 1)  # lsl #2
    LDR_X_LOAD_HEX = SWITCH_HEX.replace("2b696838", "2b7968f8", 1)  # lsl #3
    # ADD operand extension / width variants.
    ADD_UXTW2 = "4a492b8b"   # add x10, x10, w11, uxtw #2
    ADD_SXTW2 = "4ac92b8b"   # add x10, x10, w11, sxtw #2
    ADD_UXTX2 = "4a692b8b"   # add x10, x10, x11, uxtx #2
    ADD_SXTX2 = "4ae92b8b"   # add x10, x10, x11, sxtx #2
    ADD_UXTB_HEX = SWITCH_HEX.replace("4a090b8b", "4a012b8b", 1)
    ADD_W_DEST_HEX = SWITCH_HEX.replace("4a090b8b", "4a090b0b", 1)
    ADD_LSL5_HEX = SWITCH_HEX.replace("4a090b8b", "4a1d0b8b", 1)
    # Load result register w11 is overwritten before ADD reads x11.
    LOAD_RESULT_OVERWRITE_HEX = (
        "1f0d00f1" + "88010054" + "09000090" + "29010091" +
        "8a000010" + "2b696838" + "eb030c2a" + "4a090b8b" +
        "40011fd6" + "1f2003d5" * 4 + "c0035fd6"
    )
    BYTE_NEG1_TABLE = b"\x00\xff\x00\x00"
    HALF_NEG1_TABLE = b"\x00\x00\xff\xff" + b"\x00\x00\x00\x00"
    WORD_NEG1_TABLE = b"".join(v.to_bytes(4, "little", signed=True) for v in (0, -1, 0, 0))
    QWORD_NEG1_TABLE = b"".join(v.to_bytes(8, "little", signed=True) for v in (0, -1, 0, 0))

    @staticmethod
    def _with_add(hex_bytes, add_hex):
        return hex_bytes.replace("4a090b8b", add_hex, 1)

    def _make_elf(self, table_bytes=b"\x00\x01\x02\x03", hex_bytes=None,
                  func_start=0x1000, func_end=0x1034,
                  reloc_addrs=(0x1008, 0x100C), br_addr=0x101C, table_addr=0x2000):
        hex_bytes = hex_bytes or self.SWITCH_HEX
        insns = disasm(hex_bytes, func_start)
        sec = FakeSym("", 0, 3)
        relocs = [
            (".rela.text", reloc_addrs[0], 275, sec, table_addr),
            (".rela.text", reloc_addrs[1], 277, sec, table_addr),
        ]
        elf = fake_elf(insns, relocs)
        elf.read_module_data = lambda addr, size: (
            table_bytes[addr - table_addr:addr - table_addr + size]
            if table_addr <= addr < table_addr + len(table_bytes)
            else None
        )
        return elf, elf.insn_index[br_addr]

    def test_clang_switch_jump_table_recognized(self):
        elf, idx = self._make_elf(b"\x00\x01\x02\x03")
        self.assertTrue(cc.is_kcfi_local_jump_table(elf, 0x1000, 0x1034, idx))

    def test_jump_table_requires_bound_guard(self):
        elf, idx = self._make_elf(
            b"\x00\x01\x02\x03", hex_bytes=self.NO_GUARD_HEX,
            func_end=0x102c, reloc_addrs=(0x1000, 0x1004), br_addr=0x1014,
        )
        self.assertFalse(cc.is_kcfi_local_jump_table(elf, 0x1000, 0x102c, idx))

    def test_jump_table_entry_out_of_table_bounds_rejected(self):
        # Only 2 bytes available for the 4-entry table.
        elf, idx = self._make_elf(b"\x00\x01")
        self.assertFalse(cc.is_kcfi_local_jump_table(elf, 0x1000, 0x1034, idx))

    def test_jump_table_external_target_rejected(self):
        # Third entry points to 0x1020 + 0x20*4 = 0x10a0, outside current function.
        elf, idx = self._make_elf(b"\x00\x01\x20\x03")
        self.assertFalse(cc.is_kcfi_local_jump_table(elf, 0x1000, 0x1034, idx))

    def test_jump_table_guard_target_must_bypass_dispatch(self):
        # b.hi at 0x1004 targets 0x1018 inside the dispatch path, not default.
        hex_bytes = self.SWITCH_HEX.replace("68010054", "a8000054", 1)
        elf, idx = self._make_elf(hex_bytes=hex_bytes)
        self.assertFalse(cc.is_kcfi_local_jump_table(elf, 0x1000, 0x1034, idx))

    def test_jump_table_guard_must_dominate_branch(self):
        # Entry b jumps directly to the final br, bypassing cmp/b.hi.
        elf, idx = self._make_elf(
            hex_bytes=self.BYPASS_GUARD_HEX, func_start=0x0ff8,
            func_end=0x1034, reloc_addrs=(0x1008, 0x100C), br_addr=0x101C,
        )
        self.assertFalse(cc.is_kcfi_local_jump_table(elf, 0x0ff8, 0x1034, idx))

    def test_jump_table_index_overwritten_after_cmp_rejected(self):
        elf, idx = self._make_elf(
            hex_bytes=self.INDEX_OVERWRITE_HEX, func_end=0x1038,
            reloc_addrs=(0x100C, 0x1010), br_addr=0x1020,
        )
        self.assertFalse(cc.is_kcfi_local_jump_table(elf, 0x1000, 0x1038, idx))

    def test_jump_table_cmp_w_with_full_x_index_rejected(self):
        elf, idx = self._make_elf(hex_bytes=self.CMP_W_FULL_X_HEX)
        self.assertFalse(cc.is_kcfi_local_jump_table(elf, 0x1000, 0x1034, idx))

    def test_jump_table_cmp_w_with_uxtw_index_accepted(self):
        elf, idx = self._make_elf(hex_bytes=self.CMP_W_UXTW_HEX)
        self.assertTrue(cc.is_kcfi_local_jump_table(elf, 0x1000, 0x1034, idx))

    def test_jump_table_cmp_x_with_full_x_index_accepted(self):
        elf, idx = self._make_elf(hex_bytes=self.SWITCH_HEX)
        self.assertTrue(cc.is_kcfi_local_jump_table(elf, 0x1000, 0x1034, idx))

    def test_jump_table_cmp_w_with_zero_extended_producer_accepted(self):
        elf, idx = self._make_elf(
            hex_bytes=self.ZERO_EXT_SWITCH_HEX, func_start=0x0FFC,
        )
        self.assertTrue(cc.is_kcfi_local_jump_table(elf, 0x0FFC, 0x1034, idx))

    def test_jump_table_alias_register_write_after_cmp_rejected(self):
        elf, idx = self._make_elf(
            hex_bytes=self.ALIAS_X_WRITE_HEX, func_end=0x1038,
            reloc_addrs=(0x100C, 0x1010), br_addr=0x1020,
        )
        self.assertFalse(cc.is_kcfi_local_jump_table(elf, 0x1000, 0x1038, idx))

    def test_jump_table_unrecognized_index_extension_rejected(self):
        elf, idx = self._make_elf(hex_bytes=self.SXTX_EXT_HEX)
        self.assertFalse(cc.is_kcfi_local_jump_table(elf, 0x1000, 0x1034, idx))

    def test_jump_table_unknown_indirect_predecessor_rejected(self):
        # An earlier br has unknown targets, so dominance cannot be proven.
        elf, idx = self._make_elf(
            hex_bytes=self.UNKNOWN_INDIRECT_HEX, func_start=0x0ff8,
            func_end=0x1034, reloc_addrs=(0x1008, 0x100C), br_addr=0x101C,
        )
        self.assertFalse(cc.is_kcfi_local_jump_table(elf, 0x0ff8, 0x1034, idx))

    def _jump_table_info_codes(self, elf, func_start, func_end):
        report = cc.Report("test", pathlib.Path("test.ko"))
        if not hasattr(elf, "symbols_by_name"):
            elf.symbols_by_name = {"__kcfi_typeid_test": []}
        elf.function_for = lambda addr: (
            (func_start, func_end, "test") if func_start <= addr < func_end else None
        )
        with mock.patch.object(cc, "validate_raw_leaf_specs", return_value=set()), \
             mock.patch.object(cc, "extract_kcfi_hash_before", return_value=(None, "unprotected")):
            cc.handle_kcfi(elf, {"cfi_enforced": True}, {}, report)
        return [i.code for i in report.issues if i.level == "INFO"]

    def _assert_no_jump_table_info(self, elf, func_start, func_end):
        self.assertNotIn(
            "kcfi_local_jump_table",
            self._jump_table_info_codes(elf, func_start, func_end),
        )

    def _assert_recognized_info(self, elf, func_start, func_end):
        self.assertIn(
            "kcfi_local_jump_table",
            self._jump_table_info_codes(elf, func_start, func_end),
        )

    def _assert_rejected_no_info(self, elf, func_start, func_end, idx):
        self.assertFalse(cc.is_kcfi_local_jump_table(elf, func_start, func_end, idx))
        self._assert_no_jump_table_info(elf, func_start, func_end)

    def _assert_accepted_info(self, elf, func_start, func_end, idx):
        self.assertTrue(cc.is_kcfi_local_jump_table(elf, func_start, func_end, idx))
        self._assert_recognized_info(elf, func_start, func_end)

    def test_jump_table_zero_extend_not_cross_bl_rejected(self):
        elf, idx = self._make_elf(hex_bytes=self.ZERO_EXT_BL_HEX, func_start=0x0FF8)
        self._assert_rejected_no_info(elf, 0x0FF8, 0x1034, idx)

    def test_jump_table_zero_extend_not_cross_blr_rejected(self):
        elf, idx = self._make_elf(hex_bytes=self.ZERO_EXT_BLR_HEX, func_start=0x0FF8)
        self._assert_rejected_no_info(elf, 0x0FF8, 0x1034, idx)

    def test_jump_table_zero_extend_producer_must_dominate_cmp(self):
        elf, idx = self._make_elf(
            hex_bytes=self.BRANCH_BYPASS_ZERO_EXT_HEX, func_start=0x0FF8,
        )
        self._assert_rejected_no_info(elf, 0x0FF8, 0x1034, idx)

    def test_jump_table_zero_extend_direct_producer_still_accepted(self):
        elf, idx = self._make_elf(hex_bytes=self.ZERO_EXT_SWITCH_HEX, func_start=0x0FFC)
        self.assertTrue(cc.is_kcfi_local_jump_table(elf, 0x0FFC, 0x1034, idx))

    def test_jump_table_uxtw_and_full_x_still_accepted(self):
        elf, idx = self._make_elf(hex_bytes=self.CMP_W_UXTW_HEX)
        self.assertTrue(cc.is_kcfi_local_jump_table(elf, 0x1000, 0x1034, idx))
        elf, idx = self._make_elf(hex_bytes=self.SWITCH_HEX)
        self.assertTrue(cc.is_kcfi_local_jump_table(elf, 0x1000, 0x1034, idx))

    def test_jump_table_default_path_reenter_branch_rejected(self):
        elf, idx = self._make_elf(hex_bytes=self.DEFAULT_REENTER_HEX)
        self._assert_rejected_no_info(elf, 0x1000, 0x1034, idx)

    def test_jump_table_default_path_unknown_indirect_rejected(self):
        elf, idx = self._make_elf(hex_bytes=self.DEFAULT_UNKNOWN_BR_HEX)
        self._assert_rejected_no_info(elf, 0x1000, 0x1034, idx)

    def test_jump_table_default_path_normal_exit_accepted(self):
        elf, idx = self._make_elf(hex_bytes=self.SWITCH_HEX)
        self.assertTrue(cc.is_kcfi_local_jump_table(elf, 0x1000, 0x1034, idx))

    def test_jump_table_undecoded_internal_successor_rejected(self):
        elf, idx = self._make_elf(
            hex_bytes=self.UNDECODED_INTERNAL_HEX, func_start=0x0FF8,
            func_end=0x1040,
        )
        self._assert_rejected_no_info(elf, 0x0FF8, 0x1040, idx)

    def test_jump_table_ldr_w_width4_accepted(self):
        # ldr w11,[x9,x8,lsl#2] with four 4-byte entries (offsets 0,4,8,12).
        table = b"".join(v.to_bytes(4, "little") for v in (0, 1, 2, 3))
        elf, idx = self._make_elf(table_bytes=table, hex_bytes=self.LDR_W_HEX)
        self.assertTrue(cc.is_kcfi_local_jump_table(elf, 0x1000, 0x1034, idx))

    def test_jump_table_ldr_x_width8_accepted(self):
        # ldr x11,[x9,x8,lsl#3] with four 8-byte entries (offsets 0,8,16,24).
        table = b"".join(v.to_bytes(8, "little") for v in (0, 1, 2, 3))
        elf, idx = self._make_elf(table_bytes=table, hex_bytes=self.LDR_X_HEX)
        self.assertTrue(cc.is_kcfi_local_jump_table(elf, 0x1000, 0x1034, idx))

    def test_jump_table_ldr_x_not_read_as_width4(self):
        # Actual 8-byte entry 1 is huge; a mistaken 4-byte reader would see
        # four small words 0,0,0,1 and accept.
        table = (
            (0).to_bytes(8, "little")
            + (0x0000000100000000).to_bytes(8, "little")
            + (0).to_bytes(8, "little")
            + (0).to_bytes(8, "little")
        )
        elf, idx = self._make_elf(table_bytes=table, hex_bytes=self.LDR_X_HEX)
        self._assert_rejected_no_info(elf, 0x1000, 0x1034, idx)

    def test_jump_table_ldrsw_sign_extends_entry(self):
        table = b"".join(v.to_bytes(4, "little", signed=True) for v in (0, -1, 0, 0))
        elf, idx = self._make_elf(table_bytes=table, hex_bytes=self.LDRSW_HEX)
        self.assertTrue(cc.is_kcfi_local_jump_table(elf, 0x1000, 0x1034, idx))

    def test_jump_table_index_shift_mismatch_rejected(self):
        # Index shift 0 with ldr w (width 4) reads overlapping bytes; the actual
        # load positions differ from contiguous 4-byte slots and must be rejected.
        table = b"".join(v.to_bytes(4, "little") for v in (0, 1, 2, 3))
        elf, idx = self._make_elf(table_bytes=table, hex_bytes=self.LDR_W_SHIFT0_HEX)
        self._assert_rejected_no_info(elf, 0x1000, 0x1034, idx)

    def test_jump_table_ldrsb_w_vs_x_semantics(self):
        # Entry -1: ldrsb x11 sign-extends to 64-bit (target base-4 = 0x101c);
        # ldrsb w11 only sign-extends to 32-bit then zeroes x11[63:32], so the
        # actual addend is +0xFFFFFFFF and the target is far outside.
        elf, idx = self._make_elf(
            table_bytes=self.BYTE_NEG1_TABLE, hex_bytes=self.LDRSB_X_HEX,
        )
        self._assert_accepted_info(elf, 0x1000, 0x1034, idx)
        elf, idx = self._make_elf(
            table_bytes=self.BYTE_NEG1_TABLE, hex_bytes=self.LDRSB_W_HEX,
        )
        self._assert_rejected_no_info(elf, 0x1000, 0x1034, idx)

    def test_jump_table_ldrsh_w_vs_x_semantics(self):
        elf, idx = self._make_elf(
            table_bytes=self.HALF_NEG1_TABLE, hex_bytes=self.LDRSH_X_HEX,
        )
        self._assert_accepted_info(elf, 0x1000, 0x1034, idx)
        elf, idx = self._make_elf(
            table_bytes=self.HALF_NEG1_TABLE, hex_bytes=self.LDRSH_W_HEX,
        )
        self._assert_rejected_no_info(elf, 0x1000, 0x1034, idx)

    def test_jump_table_ldrsw_x_sign_extends_negative_entry(self):
        elf, idx = self._make_elf(
            table_bytes=self.WORD_NEG1_TABLE, hex_bytes=self.LDRSW_HEX,
        )
        self._assert_accepted_info(elf, 0x1000, 0x1034, idx)

    def test_jump_table_add_uxtw_and_sxtw_semantics(self):
        table = b"".join(v.to_bytes(4, "little") for v in (0, 1, 0, 0))
        elf, idx = self._make_elf(
            table_bytes=table, hex_bytes=self._with_add(self.LDR_W_LOAD_HEX, self.ADD_UXTW2),
        )
        self._assert_accepted_info(elf, 0x1000, 0x1034, idx)
        # 0xFFFFFFFF as UXTW is +0xFFFFFFFF, but as SXTW is -1.
        elf, idx = self._make_elf(
            table_bytes=self.WORD_NEG1_TABLE,
            hex_bytes=self._with_add(self.LDR_W_LOAD_HEX, self.ADD_SXTW2),
        )
        self._assert_accepted_info(elf, 0x1000, 0x1034, idx)
        elf, idx = self._make_elf(
            table_bytes=self.WORD_NEG1_TABLE,
            hex_bytes=self._with_add(self.LDR_W_LOAD_HEX, self.ADD_UXTW2),
        )
        self._assert_rejected_no_info(elf, 0x1000, 0x1034, idx)

    def test_jump_table_add_uxtx_and_sxtx_semantics(self):
        for add_hex in (self.ADD_UXTX2, self.ADD_SXTX2):
            elf, idx = self._make_elf(
                table_bytes=self.QWORD_NEG1_TABLE,
                hex_bytes=self._with_add(self.LDR_X_LOAD_HEX, add_hex),
            )
            self._assert_accepted_info(elf, 0x1000, 0x1034, idx)

    def test_jump_table_mismatched_load_width_and_add_ext_rejected(self):
        # ldrsb x11 -> -1 in X, then UXTW reads only low 32 bits (+0xFFFFFFFF):
        # old code ignored ext and would have accepted target base-4.
        elf, idx = self._make_elf(
            table_bytes=self.BYTE_NEG1_TABLE,
            hex_bytes=self._with_add(self.LDRSB_X_HEX, self.ADD_UXTW2),
        )
        self._assert_rejected_no_info(elf, 0x1000, 0x1034, idx)
        # ldrsb w11 (+0xFFFFFFFF in X) followed by SXTW recovers -1.
        elf, idx = self._make_elf(
            table_bytes=self.BYTE_NEG1_TABLE,
            hex_bytes=self._with_add(self.LDRSB_W_HEX, self.ADD_SXTW2),
        )
        self._assert_accepted_info(elf, 0x1000, 0x1034, idx)
        # 32-bit ADD destination cannot carry the 64-bit jump target.
        elf, idx = self._make_elf(
            table_bytes=b"\x00\x01\x02\x03", hex_bytes=self.ADD_W_DEST_HEX,
        )
        self._assert_rejected_no_info(elf, 0x1000, 0x1034, idx)

    def test_jump_table_unsupported_add_ext_or_shift_rejected(self):
        for hex_bytes in (self.ADD_UXTB_HEX, self.ADD_LSL5_HEX):
            elf, idx = self._make_elf(
                table_bytes=b"\x00\x01\x02\x03", hex_bytes=hex_bytes,
            )
            self._assert_rejected_no_info(elf, 0x1000, 0x1034, idx)

    def test_jump_table_load_result_alias_overwrite_rejected(self):
        elf, idx = self._make_elf(
            table_bytes=b"\x00\x01\x02\x03",
            hex_bytes=self.LOAD_RESULT_OVERWRITE_HEX,
            func_end=0x1038, br_addr=0x1020,
        )
        self._assert_rejected_no_info(elf, 0x1000, 0x1038, idx)

    def test_non_jump_table_br_not_recognized(self):
        insns = disasm("00011fd6", 0x1000)
        elf = fake_elf(insns)
        elf.insn_index = {0x1000: 0}
        self.assertFalse(cc.is_kcfi_local_jump_table(elf, 0x1000, 0x1010, 0))


if __name__ == "__main__":
    unittest.main()
