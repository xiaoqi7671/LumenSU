#!/usr/bin/env python3
"""Host-side state-machine test for ksud input/read/fstat quiesce-resume.

This models the exact state transitions in kernel/runtime/ksud_integration.c
and asserts against simulated resource tables (kprobe and syscall-table slots).
It is NOT a real kprobe/syscall-table execution test; those require a device.
"""
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = (ROOT / "kernel/runtime/ksud_integration.c").read_text()


def body(name):
    start = SRC.index(name)
    brace = SRC.index("{", start)
    depth = 0
    for i in range(brace, len(SRC)):
        if SRC[i] == "{":
            depth += 1
        elif SRC[i] == "}":
            depth -= 1
            if depth == 0:
                return SRC[start:i + 1]
    raise AssertionError(name)


def source_checks():
    q = body("ksu_ksud_quiesce(")
    r = body("ksu_ksud_resume(")
    w = body("do_stop_input_hook(")
    assert "ksud_resume_input_hook = true" not in w
    assert q.index("unregister_kprobe(&input_event_kp)") < q.index("if (!stopped_runtime)") < q.index("ksud_resume_input_hook = true")
    assert "register_kprobe(&input_event_kp)" in r
    assert "input_event_registered = true" in r
    assert "ksud_resume_input_hook = false" in r
    # read and fstat flags are set only for successful table unhook.
    assert re.search(r"ret = ksu_syscall_table_unhook\(__NR_read\);\s*if \(ret == 0\) \{\s*ksud_resume_read_hook = true;", q)
    assert re.search(r"ret = ksu_syscall_table_unhook\(__NR_fstat\);\s*if \(ret == 0\) \{\s*ksud_resume_fstat_hook = true;", q)
    # Resume gates each restore on the saved flag and clears it only after success.
    assert re.search(r"if \(ksud_resume_read_hook\) \{\s*ret = ksu_syscall_table_hook\(__NR_read.*?if \(ret\).*?return ret;\s*\}\s*ksud_resume_read_hook = false;", r, re.S)
    assert re.search(r"if \(ksud_resume_fstat_hook\) \{\s*ret = ksu_syscall_table_hook\(__NR_fstat.*?if \(ret\).*?return ret;\s*\}\s*ksud_resume_fstat_hook = false;", r, re.S)
    print("ksud recovery source checks: PASS")


class Ksuds:
    def __init__(self):
        self.input = False
        self.table = {}  # syscall nr -> callback name
        self.resume_input = False
        self.resume_read = False
        self.resume_fstat = False
        self.quiesce_active = False
        self.quiescing = False
        self.fail_input_register = False
        self.stopped = False
        self.pending_stop = False
        self.fail_fstat_unhook = 0
        self.fail_fstat_hook = 0

    def runtime_stop_runtime(self):
        if not self.quiescing and not self.stopped:
            self.stopped = True
            self.pending_stop = True

    def quiesce(self):
        self.quiescing = True
        if not self.quiesce_active:
            self.resume_input = self.resume_read = self.resume_fstat = False
            self.quiesce_active = True
        # cancel_work_sync(): pending runtime stop is cancelled, but stopped
        # remains true and must still suppress resurrection.
        self.pending_stop = False
        if self.input:
            self.input = False
            if not self.stopped:
                self.resume_input = True
        # __NR_read is 63 on arm64; __NR_fstat is 80.  -ENOENT preserves any
        # resume flag from an earlier quiesce pass (idempotent repeat).
        if self.table.pop(63, None) is not None:
            self.resume_read = True
        if 80 in self.table:
            if self.fail_fstat_unhook:
                return self.fail_fstat_unhook  # slot stays installed
            del self.table[80]
            self.resume_fstat = True
        return 0

    def resume(self):
        if self.resume_input:
            if self.fail_input_register:
                return self.fail_input_register
            assert not self.input, "duplicate input kprobe registration"
            self.input = True
            self.resume_input = False
        if self.resume_read:
            assert 63 not in self.table, "duplicate read hook"
            self.table[63] = "ksu_sys_read"
            self.resume_read = False
        if self.resume_fstat:
            if self.fail_fstat_hook:
                return self.fail_fstat_hook
            assert 80 not in self.table, "duplicate fstat hook"
            self.table[80] = "ksu_sys_fstat"
            self.resume_fstat = False
        self.quiescing = False
        self.quiesce_active = False
        return 0


def run_cases():
    # 1. registered input restored after quiesce.
    k = Ksuds(); k.input = True
    assert k.quiesce() == 0 and not k.input and k.resume_input
    assert k.resume() == 0 and k.input and not k.resume_input
    # 2. originally unregistered input stays unregistered.
    k = Ksuds()
    assert k.quiesce() == 0 and not k.resume_input
    assert k.resume() == 0 and not k.input
    # 3. quiesce then later subsystem failure -> rollback resumes input.
    k = Ksuds(); k.input = True
    assert k.quiesce() == 0 and not k.input
    assert k.resume() == 0 and k.input  # lifecycle rollback calls resume
    # 4. read restore succeeds, fstat restore fails; retry resumes only fstat.
    k = Ksuds(); k.table = {63: "read", 80: "fstat"}; k.fail_fstat_hook = -5
    assert k.quiesce() == 0 and k.resume_read
    assert k.resume() == -5
    assert k.table.get(63) == "ksu_sys_read" and 80 not in k.table
    assert not k.resume_read and k.resume_fstat
    k.fail_fstat_hook = 0
    assert k.resume() == 0 and k.table.get(80) == "ksu_sys_fstat"
    assert not k.resume_fstat and not k.quiesce_active
    # 5. input restore failure reports error and remains retryable.
    k = Ksuds(); k.input = True; k.fail_input_register = -17
    assert k.quiesce() == 0 and not k.input
    assert k.resume() == -17 and not k.input and k.resume_input
    k.fail_input_register = 0
    assert k.resume() == 0 and k.input and not k.resume_input
    # 6. repeated quiesce/resume is idempotent.
    k = Ksuds(); k.input = True; k.table = {63: "read", 80: "fstat"}
    for _ in range(3):
        assert k.quiesce() == 0 and not k.input and not k.table
        assert k.resume() == 0 and k.input and set(k.table) == {63, 80}
    # 6b. repeated quiesce before resume must not lose saved flags.
    k = Ksuds(); k.input = True; k.table = {63: "read", 80: "fstat"}
    assert k.quiesce() == 0 and k.quiesce() == 0
    assert k.resume_input and k.resume_read and k.resume_fstat
    assert k.resume() == 0 and k.input and set(k.table) == {63, 80}
    # 7. partial quiesce failure keeps unremoved slot and resumes removed ones.
    k = Ksuds(); k.input = True; k.table = {63: "read", 80: "fstat"}
    k.fail_fstat_unhook = -5
    assert k.quiesce() == -5
    assert not k.input and 63 not in k.table and 80 in k.table
    assert k.resume_input and k.resume_read and not k.resume_fstat
    assert k.resume() == 0
    assert k.input and k.table[63] == "ksu_sys_read" and 80 in k.table
    # 8. runtime permanent stop that already ran is not resurrected.
    k = Ksuds(); k.input = True; k.runtime_stop_runtime(); k.input = False
    assert k.quiesce() == 0 and not k.resume_input
    assert k.resume() == 0 and not k.input
    # 8b. runtime stop work cancelled by quiesce still suppresses resurrection.
    k = Ksuds(); k.input = True; k.runtime_stop_runtime()
    assert k.quiesce() == 0 and not k.resume_input
    assert k.resume() == 0 and not k.input
    print("ksud recovery state-machine cases: PASS (10 cases)")


if __name__ == "__main__":
    source_checks()
    run_cases()
