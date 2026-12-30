#!/usr/bin/env python3
"""Static checks, lifecycle rollback simulation and host-side C executable
test for LumenSU lifecycle quiesce-failure rollback.

The C test compiles the real kernel/core/lifecycle.c against small host stub
headers to verify state transitions, callback order, retry and fatal rollback.
These tests do not compile/load a real kernel module and cannot prove real
kernel concurrency or vendor KMI behavior.
"""
import pathlib
import re
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
LIFECYCLE_C = ROOT / "kernel/core/lifecycle.c"
LIFECYCLE_H = ROOT / "kernel/core/lifecycle.h"


def body(name, text):
    search = 0
    while True:
        start = text.index(name, search)
        paren = 0
        brace = None
        i = start + len(name) - 1
        while i < len(text):
            ch = text[i]
            if ch == "(":
                paren += 1
            elif ch == ")":
                paren -= 1
            elif paren == 0 and ch == "{":
                brace = i
                break
            elif paren == 0 and ch == ";":
                break
            i += 1
        if brace is not None:
            break
        search = start + 1
    depth = 0
    for i in range(brace, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[start:i + 1]
    raise AssertionError(f"unterminated function {name}")


def parse_string_array(text, name):
    m = re.search(rf"{re.escape(name)}\[\]\s*=\s*\{{([^}}]*)\}}", text, re.S)
    assert m, f"missing dependency array {name}"
    return re.findall(r'"([^"]+)"', m.group(1))


# name -> (source, quiesce symbol, resume symbol, required tokens in resume body, dependency array name or None)
SUBSYSTEMS = {
    "allowlist": (
        "kernel/policy/allowlist.c", "ksu_allowlist_quiesce", "ksu_allowlist_resume",
        ["ksu_allowlist_quiescing = false", "allowlist_schedule_locked", "wake_up_all"], None),
    "feature": (
        "kernel/policy/feature.c", "ksu_feature_quiesce", "ksu_feature_resume",
        ["feature_saved_handlers", "feature_handlers", "ksu_feature_quiescing = false"], None),
    "extension": (
        "kernel/extension/extension.c", "ksu_extension_quiesce", "ksu_extension_resume",
        ["extension_saved_handlers", "extension_handlers", "ksu_extension_quiescing = false"], None),
    "sulog": (
        "kernel/feature/sulog.c", "ksu_sulog_quiesce", "ksu_sulog_resume",
        ["ksu_sulog_saved_enabled", "ksu_sulog_enabled", "ksu_sulog_quiescing, false"], "ksu_sulog_deps"),
    "selinux_hide": (
        "kernel/feature/selinux_hide.c", "ksu_selinux_hide_quiesce", "ksu_selinux_hide_resume",
        ["sh_enable_locked", "sh_register_probes", "ksu_register_feature_handler"], "ksu_selinux_hide_deps"),
    "avc_spoof": (
        "kernel/feature/avc_spoof.c", "ksu_avc_quiesce", "ksu_avc_resume",
        ["avc_spoof_enable_internal", "ksu_register_feature_handler", "avc_saved_disable"], "ksu_avc_deps"),
    "mount_hide": (
        "kernel/feature/mount_hide.c", "ksu_mount_hide_quiesce", "ksu_mount_hide_resume",
        ["ksu_register_feature_handler", "ksu_mount_hide_accepting, true", "ksu_mount_hide_quiesce_active = false"], "ksu_mount_hide_deps"),
    "lsm_hook": (
        "kernel/hook/lsm_hook.c", "ksu_lsm_quiesce", "ksu_lsm_resume",
        ["ksu_lsm_quiescing = false"], None),
    "file_wrapper": (
        "kernel/infra/file_wrapper.c", "ksu_file_wrapper_quiesce", "ksu_file_wrapper_resume",
        ["return 0"], None),
    "preinit": (
        "kernel/preinit/preinit.c", "ksu_preinit_quiesce", "ksu_preinit_resume",
        ["ksu_preinit_detached_file", "ksu_preinit_file"], None),
    "throne_tracker": (
        "kernel/manager/throne_tracker.c", "ksu_throne_quiesce", "ksu_throne_resume",
        ["ksu_sig_fallback_resume", "throne_quiesce_active = false"], "ksu_throne_deps"),
    "observer": (
        "kernel/manager/pkg_observer.c", "ksu_observer_quiesce", "ksu_observer_resume",
        ["ksu_observer_exiting = false", "schedule_delayed_work"], "ksu_observer_deps"),
    "supercall": (
        "kernel/supercall/supercall.c", "ksu_supercall_quiesce", "ksu_supercall_resume",
        ["register_kprobe", "ksu_supercall_reboot_registered", "ksu_supercall_accepting, true", "ksu_supercall_quiescing, false"], "ksu_supercall_deps"),
    "ksud": (
        "kernel/runtime/ksud_integration.c", "ksu_ksud_quiesce", "ksu_ksud_resume",
        ["register_kprobe", "ksu_syscall_table_hook", "ksud_quiescing = false", "ksud_quiesce_active = false"], "ksu_ksud_deps"),
    "syscall": (
        "kernel/hook/syscall_hook_manager.c", "ksu_syscall_hook_manager_quiesce", "ksu_syscall_hook_manager_resume",
        ["ksu_syscall_hook_resume", "resume_tp_probes", "register_trace_prio_sys_enter", "ksu_sucompat_init", "ksu_kernel_umount_init", "ksu_register_syscall_hook", "ksu_hook_manager_accepting, true"], None),
}


def static_checks():
    lifecycle = LIFECYCLE_C.read_text()
    header = LIFECYCLE_H.read_text()
    assert "int (*resume)(void);" in header
    assert "KSU_LIFECYCLE_ROLLING_BACK" in header
    assert "KSU_LIFECYCLE_ROLLBACK_FAILED" in header
    assert "KSU_SUBSYSTEM_ROLLING_BACK" in header
    assert "if (!subsystem || !subsystem->name || !subsystem->quiesce || !subsystem->resume)" in lifecycle

    resume_one = body("ksu_lifecycle_resume_one(", lifecycle)
    assert "sub->resume()" in resume_one
    # The state lock must be dropped before invoking a subsystem callback.
    assert resume_one.index("mutex_unlock(&ksu_lifecycle_mutex)") < resume_one.index("sub->resume()")
    assert resume_one.index("sub->resume()") < resume_one.index("mutex_lock(&ksu_lifecycle_mutex);", resume_one.index("sub->resume()"))

    rollback = body("ksu_lifecycle_rollback_after_failure(", lifecycle)
    assert "KSU_LIFECYCLE_ROLLING_BACK" in rollback
    assert "KSU_LIFECYCLE_QUIESCE_FAILED" in rollback
    assert "KSU_LIFECYCLE_ROLLBACK_FAILED" in rollback
    assert "ksu_lifecycle_resume_one(failed_idx" in rollback
    # Failed subsystem is resumed first, then previous quiesced subsystems are
    # resumed in reverse quiesce order (dependencies before dependents).
    assert rollback.index("ksu_lifecycle_resume_one(failed_idx") < rollback.index("for (p = failed_pos; p > 0; p--)")
    assert "unsigned int idx = order[p - 1];" in rollback
    assert "return quiesce_ret ? quiesce_ret : -EUCLEAN;" in rollback
    assert "return ret;" in rollback

    quiesce_registered = body("ksu_lifecycle_quiesce_registered(", lifecycle)
    assert "sub->quiesce()" in quiesce_registered
    assert "ksu_lifecycle_rollback_after_failure(order, i, idx, ret, allow_missing_deps, status)" in quiesce_registered
    # No lifecycle state lock held across quiesce callback.
    assert quiesce_registered.index("mutex_unlock(&ksu_lifecycle_mutex)") < quiesce_registered.index("sub->quiesce()")

    retry_rollback = body("ksu_lifecycle_retry_rollback_locked(", lifecycle)
    assert "ksu_global_state != KSU_LIFECYCLE_ROLLBACK_FAILED" in retry_rollback
    assert "KSU_LIFECYCLE_ROLLING_BACK" in retry_rollback
    assert "ksu_lifecycle_resume_one(idx, &resume_failed_idx)" in retry_rollback
    assert "state == KSU_SUBSYSTEM_RUNNING" in retry_rollback
    assert "ksu_global_state = KSU_LIFECYCLE_QUIESCE_FAILED" in retry_rollback
    assert "ksu_global_state = KSU_LIFECYCLE_ROLLBACK_FAILED" in retry_rollback
    assert "ksu_rollback_origin_error" in retry_rollback
    assert "state == KSU_SUBSYSTEM_RELEASED" in retry_rollback
    public_retry = body("ksu_lifecycle_retry_rollback(", lifecycle)
    assert "ksu_lifecycle_retry_rollback_locked(status)" in public_retry
    assert "int ksu_lifecycle_retry_rollback(struct ksu_lifecycle_status *status);" in header

    prepare = body("ksu_lifecycle_prepare_unload(", lifecycle)
    assert "ksu_global_state == KSU_LIFECYCLE_ROLLBACK_FAILED" in prepare
    assert "ksu_lifecycle_retry_rollback_locked(status)" in prepare
    assert "refusing unload: previous rollback failed" not in prepare
    assert "ksu_global_state = KSU_LIFECYCLE_QUIESCED" in prepare

    release = body("ksu_lifecycle_release_all(", lifecycle)
    assert "ksu_global_state != KSU_LIFECYCLE_QUIESCED" in release
    assert "ksu_sub_state[i] != KSU_SUBSYSTEM_QUIESCED" in release
    assert release.index("ksu_sub_state[i] != KSU_SUBSYSTEM_QUIESCED") < release.index("sub->release()")
    assert "ksu_sub_state[idx] != KSU_SUBSYSTEM_QUIESCED" in release
    assert "state is not QUIESCED" in release

    rollback_init = body("ksu_lifecycle_rollback_init(", lifecycle)
    assert "ksu_global_state == KSU_LIFECYCLE_ROLLBACK_FAILED" in rollback_init
    assert "ksu_lifecycle_retry_rollback_locked(status)" in rollback_init
    assert "ksu_lifecycle_order_locked(order, &order_count, true)" in rollback_init
    assert "ksu_registration_failed = false" in rollback_init

    # Every registered subsystem must expose a non-trivial resume callback.
    for name, (relpath, qsym, rsym, tokens, dep_name) in SUBSYSTEMS.items():
        text = (ROOT / relpath).read_text()
        assert qsym in text, f"{name}: missing {qsym}"
        assert rsym in text, f"{name}: missing {rsym}"
        assert re.search(rf"\.name\s*=\s*\"{re.escape(name)}\"", text), f"{name}: missing subsystem descriptor"
        assert re.search(rf"\.quiesce\s*=\s*{re.escape(qsym)}\s*,", text), f"{name}: quiesce not wired"
        assert re.search(rf"\.resume\s*=\s*{re.escape(rsym)}\s*,", text), f"{name}: resume not wired"
        rbody = body(rsym + "(", text)
        for token in tokens:
            assert token in rbody, f"{name}: resume missing {token!r}"
        if dep_name:
            deps = parse_string_array(text, dep_name)
            if name in ("sulog", "selinux_hide", "avc_spoof", "mount_hide"):
                assert "feature" in deps, f"{name}: must depend on feature"
            if name == "supercall":
                for d in ("allowlist", "feature", "extension", "sulog", "selinux_hide", "avc_spoof", "file_wrapper", "throne_tracker"):
                    assert d in deps, f"supercall: missing dep {d}"
            if name == "ksud":
                for d in ("allowlist", "throne_tracker", "feature", "selinux_hide"):
                    assert d in deps, f"ksud: missing dep {d}"

    # Feature-dependent subsystems must not hold their own mutex while taking
    # feature_mutex in reverse order. Check the order of unregister vs disable.
    sel = body("ksu_selinux_hide_quiesce(", (ROOT / SUBSYSTEMS["selinux_hide"][0]).read_text())
    assert sel.index("ksu_unregister_feature_handler") < sel.index("sh_disable_locked")
    avc = body("ksu_avc_quiesce(", (ROOT / SUBSYSTEMS["avc_spoof"][0]).read_text())
    assert avc.index("ksu_unregister_feature_handler") < avc.index("avc_spoof_disable_internal")
    mnt = body("ksu_mount_hide_quiesce(", (ROOT / SUBSYSTEMS["mount_hide"][0]).read_text())
    assert mnt.index("ksu_unregister_feature_handler") < mnt.index("ksu_mount_hide_accepting, false")

    # sulog fd installation must reject new fds during quiesce/resume gate.
    fd_src = (ROOT / "kernel/sulog/fd.c").read_text()
    assert "ksu_sulog_is_quiescing" in fd_src and "-ESHUTDOWN" in fd_src

    # Tracepoint helpers must not be init-only and must be safe on missing KRETPROBES.
    sysrc = (ROOT / SUBSYSTEMS["syscall"][0]).read_text()
    assert "static void __init start_tp_tracking" not in sysrc
    assert "static void __init init_tp_probes" in sysrc
    assert "free_tp_probes" in body("ksu_syscall_hook_manager_release(", sysrc)
    print("lifecycle static checks: PASS")


def p1_recovery_checks():
    """Source-level regression checks for ksud input hook and syscall resume."""
    ksud = (ROOT / "kernel/runtime/ksud_integration.c").read_text()
    worker = body("do_stop_input_hook(", ksud)
    assert "ksud_resume_input_hook = true" not in worker
    quiesce = body("ksu_ksud_quiesce(", ksud)
    unregister = quiesce.index("unregister_kprobe(&input_event_kp)")
    mark = quiesce.index("ksud_resume_input_hook = true")
    assert unregister < mark, "ksud quiesce must mark resume only after unregister"
    recheck = quiesce.index("2. Re-check")
    assert recheck < quiesce.index("if (input_event_registered)", recheck) < unregister
    assert mark < quiesce.index("mutex_unlock(&ksud_input_lock);", mark)
    resume = body("ksu_ksud_resume(", ksud)
    assert "register_kprobe(&input_event_kp)" in resume
    assert "input_event_registered = true" in resume
    assert "ksud_resume_input_hook = false" in resume

    # read/fstat use the same table-hook path and already gate each restore on
    # its saved-resume flag; fail-closed flag clearing must remain present.
    assert "ksud_resume_read_hook" in quiesce and "ksud_resume_read_hook" in resume
    assert "ksud_resume_fstat_hook" in quiesce and "ksud_resume_fstat_hook" in resume

    for arch in ("arm64", "riscv64", "x86_64"):
        hook = (ROOT / f"kernel/hook/{arch}/syscall_hook.c").read_text()
        reg = body("ksu_register_syscall_hook(", hook)
        assert "READ_ONCE(syscall_hooks[nr]) == fn" in reg, f"{arch}: restore must be idempotent"
        assert "return 0;" in reg[reg.index("READ_ONCE(syscall_hooks[nr]) == fn"):]

    mgr = (ROOT / "kernel/hook/syscall_hook_manager.c").read_text()
    resume_mgr = body("ksu_syscall_hook_manager_resume(", mgr)
    assert "rc = ksu_sucompat_init();" in resume_mgr
    assert "rc = ksu_kernel_umount_init();" in resume_mgr
    assert resume_mgr.count("if (rc)") >= 3
    assert "cleanup_failed_init" in body("ksu_syscall_hook_manager_init(", mgr)
    for rel in ("kernel/feature/sucompat.c", "kernel/feature/kernel_umount.c"):
        src = (ROOT / rel).read_text()
        fn = "ksu_sucompat_init(" if "sucompat" in rel else "ksu_kernel_umount_init("
        b = body(fn, src)
        assert "int ret = ksu_register_feature_handler" in b
        assert "return ret;" in b
        hdr = pathlib.Path(rel).with_suffix(".h")
        assert f"int {fn[:-1]}(void);" in (ROOT / hdr).read_text()
    print("P1 rollback recovery source checks: PASS")


def reverse_topo_order(registered, deps):
    remaining = list(registered)
    out = []
    while remaining:
        progress = False
        for name in list(remaining):
            if any(name in deps.get(other, []) for other in remaining if other != name):
                continue
            out.append(name)
            remaining.remove(name)
            progress = True
        if not progress:
            raise AssertionError(f"dependency cycle: {remaining}")
    return out


def graph_checks():
    deps = {}
    for name, (relpath, _q, _r, _tokens, dep_name) in SUBSYSTEMS.items():
        text = (ROOT / relpath).read_text()
        if name == "syscall":
            normal = parse_string_array(text, "ksu_syscall_manager_deps_normal")
            late = parse_string_array(text, "ksu_syscall_manager_deps_late")
        elif dep_name:
            normal = late = parse_string_array(text, dep_name)
        else:
            normal = late = []
        deps[name] = normal if normal else []
        if name == "syscall":
            late_deps = late

    # Exact registration order in kernel/core/init.c.  Reverse-topological
    # emission iterates in this order, so the order is significant.
    normal_registered = [
        "feature", "sulog", "lsm_hook", "selinux_hide", "avc_spoof",
        "supercall", "extension", "allowlist", "syscall", "throne_tracker",
        "ksud", "preinit", "file_wrapper", "observer", "mount_hide",
    ]
    late_registered = [
        "feature", "sulog", "lsm_hook", "selinux_hide", "avc_spoof",
        "supercall", "extension", "allowlist", "syscall", "throne_tracker",
        "observer", "file_wrapper", "mount_hide",
    ]
    deps_late = {**deps, "syscall": late_deps}
    for label, order, registered, d in (
        ("normal", reverse_topo_order(normal_registered, deps), normal_registered, deps),
        ("late", reverse_topo_order(late_registered, deps_late), late_registered, deps_late),
    ):
        # Quiesce: every external writer must stop before allowlist.
        for dep_owner in ("syscall", "supercall", "throne_tracker", "ksud", "observer"):
            if dep_owner in registered:
                assert order.index(dep_owner) < order.index("allowlist"), (label, dep_owner, order)
        # Feature handler users quiesce before feature; rollback resumes feature first.
        for user in ("sulog", "selinux_hide", "avc_spoof", "mount_hide", "supercall", "ksud", "syscall"):
            if user in registered:
                assert order.index(user) < order.index("feature"), (label, user, order)
    print("lifecycle dependency graph checks: PASS")


def c_executable_test():
    stubs = ROOT / "tools/test_stubs"
    src = ROOT / "tools/test_lifecycle_rollback.c"
    with tempfile.TemporaryDirectory(prefix="ksu_lifecycle_test_") as td:
        exe = pathlib.Path(td) / "test_lifecycle_rollback"
        cmd = [
            "cc", "-std=gnu11", "-Wall", "-Wextra", "-Werror",
            "-I", str(stubs), "-I", str(ROOT / "kernel/core"),
            str(src), str(LIFECYCLE_C), "-pthread", "-o", str(exe),
        ]
        subprocess.run(cmd, check=True)
        subprocess.run([str(exe)], check=True, timeout=30)
    print("lifecycle C executable test: PASS")


def main():
    static_checks()
    p1_recovery_checks()
    graph_checks()
    c_executable_test()
    print("ALL lifecycle rollback tests: PASS")


if __name__ == "__main__":
    main()
