#!/usr/bin/env python3
"""Host-side static checks and simulation for LumenSU allowlist persistence v2.

IMPORTANT: This script only performs source-level assertions and a deterministic
Python state-machine/VFS model.  It does NOT compile or load the kernel module,
and it cannot prove real kernel concurrency, workqueue lifecycle, task_work,
mutex ordering, VFS/F2FS behavior, or vendor-KMI behavior is safe.
"""

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
ALLOWLIST_C = ROOT / "kernel/policy/allowlist.c"
DISPATCH_C = ROOT / "kernel/supercall/dispatch.c"
LIFECYCLE_C = ROOT / "kernel/core/lifecycle.c"
SUPERCALL_C = ROOT / "kernel/supercall/supercall.c"
THRONE_C = ROOT / "kernel/manager/throne_tracker.c"
OBSERVER_C = ROOT / "kernel/manager/pkg_observer.c"
KSUD_C = ROOT / "kernel/runtime/ksud_integration.c"
SYSCALL_C = ROOT / "kernel/hook/syscall_hook_manager.c"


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


def parse_string_array(path, name):
    text = path.read_text()
    m = re.search(rf"{re.escape(name)}\[\]\s*=\s*\{{([^}}]*)\}}", text, re.S)
    assert m, f"missing dependency array {name} in {path}"
    return re.findall(r'"([^"]+)"', m.group(1))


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


def static_checks():
    src = ALLOWLIST_C.read_text()
    dispatch = DISPATCH_C.read_text()
    lifecycle = LIFECYCLE_C.read_text()

    bridge = body("static void ksu_allowlist_bridge_cb(", src)
    for forbidden in ("kernel_write", "vfs_fsync", "vfs_rename", "vfs_unlink",
                      "persist_allow_list_batch"):
        assert forbidden not in bridge, f"PID1 bridge must not call {forbidden}"
    assert "filp_open(KERNEL_SU_ALLOWLIST_DIR" in bridge
    assert "override_creds(ksu_cred)" in bridge

    write_fn = body("static int write_allow_list(", src)
    assert "ksu_uid_policy_mutex" not in write_fn
    assert "vfs_fsync(fp, 0)" in write_fn

    persist_fn = body("static int persist_allow_list_batch(", src)
    assert "replace_allow_list(fp, dir_file)" in persist_fn
    assert "unlink_allow_list_tmp(fp, dir_file)" in persist_fn
    assert "vfs_fsync(dir_file, 0)" in persist_fn
    assert "state_uncertain = true" in persist_fn

    open_fn = body("static struct file *allowlist_open_in_dir(", src)
    assert "file_open_root" in open_fn
    assert "KERNEL_VERSION(5, 14, 0)" in open_fn

    worker = body("static void ksu_allowlist_worker(", src)
    assert "allowlist_take_snapshot" in worker
    assert "persist_allow_list_batch" in worker
    assert "override_creds(ksu_cred)" in worker
    assert "requested_generation" in worker
    assert "persisted_generation" in worker
    assert "ksu_allowlist_quiescing" not in worker, (
        "worker must keep draining during quiesce; only the writer gate blocks new writes")

    drained = body("static bool allowlist_drained_locked(", src)
    assert "ksu_allowlist_active_writers" in drained
    assert "requested_generation" in drained and "persisted_generation" in drained
    assert "ksu_allowlist_dir_file" in drained

    quiesce = body("static int ksu_allowlist_quiesce(", src)
    assert "ever_queued" not in src
    assert "KSU_ALLOWLIST_QUIESCE_TIMEOUT_MS" in quiesce
    assert "return -EBUSY" in quiesce
    assert "ksu_allowlist_quiescing = false" in quiesce
    assert "cancel_delayed_work_sync" not in quiesce
    assert "ksu_allowlist_dir_file = NULL" not in quiesce
    assert "allowlist_schedule_locked()" in quiesce

    # Every mutation entry goes through the reversible writer admission gate.
    begin = body("static bool allowlist_writer_begin(", src)
    end = body("static void allowlist_writer_end(", src)
    assert "ksu_allowlist_quiescing" in begin and "active_writers++" in begin
    assert "active_writers--" in end
    assert "allowlist_writer_begin" in body("int ksu_set_app_profile(", src)
    assert "allowlist_writer_end" in body("int ksu_set_app_profile(", src)
    assert "allowlist_writer_begin" in body("void ksu_load_allow_list(", src)
    assert "allowlist_writer_end" in body("void ksu_load_allow_list(", src)
    assert "allowlist_writer_begin" in body("void ksu_prune_allowlist(", src)
    assert "allowlist_writer_end" in body("void ksu_prune_allowlist(", src)

    assert "ksu_persistent_allow_list();" not in dispatch
    assert "ksu_mark_running_process();" in dispatch

    # Only real persistence mutations bump generation.
    assert src.count("allowlist_note_persist_locked();") == 3
    assert "atomic64_inc(&ksu_allowlist_requested_generation)" in body(
        "static void allowlist_note_persist_locked(", src)

    # Every mutation path reaches a centralized request call.
    set_fn = body("static int __ksu_set_app_profile(", src)
    assert "allowlist_note_persist_locked" in set_fn
    assert "ksu_persistent_allow_list()" in set_fn
    prune = body("void ksu_prune_allowlist(", src)
    assert "allowlist_note_persist_locked" in prune
    assert "ksu_persistent_allow_list()" in prune
    load = body("void ksu_load_allow_list(", src)
    assert "__ksu_set_app_profile(&profile, false)" in load
    assert "allowlist_note_persist_locked" in load
    assert "ksu_persistent_allow_list()" in load

    # Lifecycle dependencies: every external writer must quiesce before the
    # allowlist, and the current reverse-topological order must put allowlist
    # after all of them (and last in the registered set).
    supercall_deps = parse_string_array(SUPERCALL_C, "ksu_supercall_deps")
    throne_deps = parse_string_array(THRONE_C, "ksu_throne_deps")
    observer_deps = parse_string_array(OBSERVER_C, "ksu_observer_deps")
    ksud_deps = parse_string_array(KSUD_C, "ksu_ksud_deps")
    syscall_normal = parse_string_array(SYSCALL_C, "ksu_syscall_manager_deps_normal")
    syscall_late = parse_string_array(SYSCALL_C, "ksu_syscall_manager_deps_late")
    assert "allowlist" in supercall_deps and "throne_tracker" in supercall_deps
    assert "allowlist" in throne_deps
    assert "throne_tracker" in observer_deps and "allowlist" in observer_deps
    assert "allowlist" in ksud_deps and "throne_tracker" in ksud_deps
    assert "allowlist" in syscall_normal and "allowlist" in syscall_late

    deps = {
        "syscall": syscall_normal,
        "supercall": supercall_deps,
        "throne_tracker": throne_deps,
        "observer": observer_deps,
        "ksud": ksud_deps,
    }
    normal_registered = [
        "feature", "sulog", "lsm_hook", "selinux_hide", "avc_spoof",
        "supercall", "extension", "mount_hide", "syscall", "allowlist",
        "throne_tracker", "ksud", "preinit", "file_wrapper", "observer",
    ]
    late_registered = [
        "feature", "sulog", "lsm_hook", "selinux_hide", "avc_spoof",
        "supercall", "extension", "allowlist", "mount_hide", "syscall",
        "throne_tracker", "observer", "file_wrapper",
    ]
    normal_order = reverse_topo_order(normal_registered, deps)
    late_order = reverse_topo_order(late_registered, {**deps, "syscall": syscall_late})
    for label, order, registered in (
        ("normal", normal_order, normal_registered),
        ("late", late_order, late_registered),
    ):
        assert order[-1] == "allowlist", (label, order)
        for writer in ("syscall", "supercall", "throne_tracker", "ksud",
                       "observer"):
            if writer in registered:
                assert order.index(writer) < order.index("allowlist"), (label, writer, order)
    print("static source checks: PASS")


class FakeFS:
    def __init__(self):
        self.files = {}
        self.events = []
        self.fail_op = None
        self.open_dir_fail = None

    def open_dir(self):
        self.events.append("open_dir")
        if self.open_dir_fail:
            return None, self.open_dir_fail
        return "dir", 0

    def open_tmp(self):
        self.events.append("open_tmp")
        if self.fail_op == "create":
            return None, -EIO
        return {}, 0

    def write_and_fsync_tmp(self, tmp, payload):
        self.events.append(("write", payload["gen"]))
        if self.fail_op == "write":
            return -EIO
        tmp["payload"] = payload
        self.events.append(("fsync_tmp", payload["gen"]))
        if self.fail_op == "fsync_tmp":
            return -EIO
        return 0

    def rename(self, tmp, name):
        self.events.append(("rename", tmp.get("payload", {}).get("gen")))
        if self.fail_op == "rename":
            return -EIO
        if "payload" in tmp:
            self.files[name] = tmp["payload"]
        return 0

    def unlink_tmp(self, tmp):
        self.events.append("unlink_tmp")
        return 0

    def fsync_dir(self):
        self.events.append("fsync_dir")
        if self.fail_op == "fsync_dir":
            return -EIO
        return 0


EIO = 5
EBUSY = 16


def normalize_profile(uid, data):
    return (int(uid), tuple(sorted((str(k), data.get(k)) for k in data if k != "padding")))


class Scheduler:
    """Model of allowlist.c bridge / single-flight worker / reversible quiesce.

    The model is intentionally deterministic and single-threaded.  It checks
    the ordering invariants and final state of the logic, not real kernel
    concurrency.
    """

    def __init__(self, fs):
        self.fs = fs
        self.profiles = {}
        self.requested = 0
        self.persisted = 0
        self.active_writers = 0
        self.bridge_inflight = False
        self.bridge_running = False
        self.worker_active = False
        self.worker_running = False
        self.dir_open = False
        self.quiescing = False
        self.retry_attempt = 0
        self.last_error = 0
        self.uncertain = False
        self.retry_scheduled = False
        self.retry_delay_ms = None
        self.dir_fd = None
        self.exited = False

    # --- allowlist writer admission gate ---
    def begin_writer(self):
        if self.quiescing:
            return False
        self.active_writers += 1
        return True

    def end_writer(self):
        assert self.active_writers > 0
        self.active_writers -= 1

    def set_profile(self, uid, data, persist=True):
        if not self.begin_writer():
            return False
        try:
            key = normalize_profile(uid, data)
            changed = self.profiles.get(uid) != key
            if changed:
                self.profiles[uid] = key
                if persist:
                    self.requested += 1
            if changed and persist:
                self.request_persist()
            return changed
        finally:
            self.end_writer()

    def request_persist(self):
        if self.requested <= self.persisted:
            return
        if self.bridge_inflight or self.worker_active:
            return
        if self.dir_open:
            self.worker_active = True
            self.retry_scheduled = False
            return
        self.bridge_inflight = True
        self.fs.events.append("queue_bridge")

    def backoff(self):
        delay = min(100 << min(self.retry_attempt, 9), 30000)
        if self.retry_attempt < 9:
            self.retry_attempt += 1
        return delay

    def schedule_retry(self):
        if self.worker_active:
            return
        self.retry_delay_ms = self.backoff()
        self.worker_active = True
        self.retry_scheduled = True
        self.fs.events.append(("queue_retry", self.retry_delay_ms))

    def run_bridge(self):
        assert self.bridge_inflight
        self.bridge_running = True
        fd, err = self.fs.open_dir()
        if fd is None:
            self.last_error = err
            self.bridge_running = False
            self.bridge_inflight = False
            self.schedule_retry()
            return
        self.dir_fd = fd
        self.dir_open = True
        self.bridge_running = False
        self.bridge_inflight = False
        self.request_persist()

    def take_snapshot(self):
        return self.requested, dict(self.profiles)

    def persist_batch(self, snapshot):
        gen, profiles = snapshot
        tmp, err = self.fs.open_tmp()
        if tmp is None:
            return err
        if self.fs.write_and_fsync_tmp(tmp, {"gen": gen, "profiles": profiles}):
            self.fs.unlink_tmp(tmp)
            return -EIO
        if self.fs.rename(tmp, ".allowlist"):
            self.fs.unlink_tmp(tmp)
            return -EIO
        if self.fs.fsync_dir():
            self.uncertain = True
            return -EIO
        return 0

    def run_worker(self):
        assert self.worker_active and not self.worker_running
        self.worker_running = True
        if not self.dir_open:
            # delayed retry slot hands control to the PID1 bridge
            self.worker_active = False
            self.worker_running = False
            self.retry_scheduled = False
            self.request_persist()
            return

        failed = False
        err = 0
        # Quiesce does not stop an admitted worker; it only blocks new writers.
        while self.requested > self.persisted:
            snapshot = self.take_snapshot()
            if snapshot[0] <= self.persisted:
                break
            err = self.persist_batch(snapshot)
            if err:
                failed = True
                break
            self.uncertain = False
            self.last_error = 0
            self.retry_attempt = 0
            self.persisted = max(self.persisted, snapshot[0])

        self.dir_open = False
        self.dir_fd = None
        self.worker_running = False
        self.worker_active = False
        if failed:
            self.last_error = err
            self.schedule_retry()
        else:
            self.request_persist()

    def run_all(self, max_steps=100):
        for _ in range(max_steps):
            if self.retry_scheduled:
                break
            if self.dir_open and not self.worker_active:
                self.request_persist()
            if self.bridge_inflight:
                self.run_bridge()
            elif self.worker_active and not self.worker_running:
                self.run_worker()
            else:
                break
        assert not self.bridge_inflight and not self.worker_running

    def drained(self):
        return (self.active_writers == 0 and not self.bridge_inflight and
                not self.bridge_running and not self.worker_active and
                not self.worker_running and not self.dir_open and
                self.requested == self.persisted and not self.uncertain)

    def quiesce_start(self):
        self.quiescing = True
        # Cancel a pending delayed retry slot, but never a running worker.
        if self.worker_active and not self.worker_running:
            self.worker_active = False
            self.retry_scheduled = False
        # Immediately reschedule dirty data instead of waiting for backoff.
        self.request_persist()

    def abort_quiesce(self):
        self.quiescing = False
        self.request_persist()
        return -EBUSY

    def quiesce_finish(self, max_steps=100):
        for _ in range(max_steps):
            if self.drained():
                return 0
            # Simulate a pending delayed retry timer firing immediately while
            # draining (the real kernel has a bounded timeout instead).
            if self.worker_active and not self.worker_running:
                self.retry_scheduled = False
                self.run_worker()
            elif self.bridge_inflight:
                self.run_bridge()
            elif self.requested > self.persisted:
                self.request_persist()
            else:
                break
        if self.drained():
            return 0
        return self.abort_quiesce()

    def quiesce(self, max_steps=100):
        self.quiesce_start()
        return self.quiesce_finish(max_steps)

    def exit_after_quiesce(self):
        # Release phase only runs after successful quiesce.
        assert self.quiescing and self.drained()
        self.exited = True
        self.dir_fd = None


def simulation_tests():
    # 1. No real persistent content change: no generation bump, no disk write.
    fs = FakeFS()
    s = Scheduler(fs)
    assert s.set_profile(10001, {"allow_su": True}) is True
    s.run_all()
    fs.events.clear()
    assert s.set_profile(10001, {"allow_su": True}) is False
    assert s.requested == 1 and s.persisted == 1
    assert fs.events == []
    assert s.set_profile(10001, {"allow_su": True, "padding": "ignored"}) is False

    # 2. Consecutive updates coalesce into a single bridge + worker, latest value.
    fs = FakeFS()
    s = Scheduler(fs)
    s.set_profile(10001, {"allow_su": True})
    s.set_profile(10002, {"allow_su": False})
    assert fs.events.count("queue_bridge") == 1
    s.run_all()
    assert s.requested == 2 and s.persisted == 2
    assert fs.files[".allowlist"]["gen"] == 2
    assert len([e for e in fs.events if e == "queue_bridge"]) == 1
    assert len([e for e in fs.events if e == "fsync_dir"]) == 1

    # 3. Update while worker is executing: current batch then another batch.
    # 4. Old generation completes, new generation continues and wins.
    fs = FakeFS()
    s = Scheduler(fs)
    s.set_profile(10001, {"allow_su": True})
    s.run_bridge()
    assert s.worker_active
    original_write = fs.write_and_fsync_tmp
    injected = {"done": False}

    def write_then_update(tmp, payload):
        ret = original_write(tmp, payload)
        if payload["gen"] == 1 and not injected["done"]:
            injected["done"] = True
            s.set_profile(10002, {"allow_su": True})
        return ret

    fs.write_and_fsync_tmp = write_then_update
    s.run_worker()
    assert injected["done"]
    assert s.requested == 2 and s.persisted == 2
    assert fs.files[".allowlist"]["gen"] == 2
    writes = [e[1] for e in fs.events if isinstance(e, tuple) and e[0] == "write"]
    assert writes == [1, 2], writes

    # 3b. Update immediately after snapshot capture (generation advances while
    #     the worker holds the old snapshot): old snapshot persists first,
    #     then the new generation is picked up by the same worker.
    fs = FakeFS()
    s = Scheduler(fs)
    s.set_profile(10001, {"allow_su": True})
    s.run_bridge()
    original_snapshot = s.take_snapshot
    snap_race = {"done": False}

    def snapshot_then_update():
        snapshot = original_snapshot()
        if snapshot[0] == 1 and not snap_race["done"]:
            snap_race["done"] = True
            s.set_profile(10002, {"allow_su": True})
        return snapshot

    s.take_snapshot = snapshot_then_update
    s.run_worker()
    assert snap_race["done"]
    assert s.requested == s.persisted == 2
    assert fs.files[".allowlist"]["gen"] == 2

    # 5. write/fsync/rename/create failures keep old file and dirty generation.
    for op in ("create", "write", "fsync_tmp", "rename"):
        fs = FakeFS()
        fs.files[".allowlist"] = {"gen": 0, "profiles": {}}
        fs.fail_op = op
        s = Scheduler(fs)
        s.set_profile(10001, {"allow_su": True})
        s.run_all()
        assert s.persisted == 0 and s.requested == 1
        assert fs.files[".allowlist"]["gen"] == 0, (op, fs.files)
        assert s.retry_scheduled and s.retry_delay_ms == 100
        fs.fail_op = None
        s.run_worker()  # retry slot has no dir_file, hands to bridge
        s.run_all()
        assert s.persisted == 1
        assert fs.files[".allowlist"]["gen"] == 1

    # Directory fsync failure after rename: uncertain, not persisted; retry clears.
    fs = FakeFS()
    fs.files[".allowlist"] = {"gen": 0, "profiles": {}}
    fs.fail_op = "fsync_dir"
    s = Scheduler(fs)
    s.set_profile(10001, {"allow_su": True})
    s.run_all()
    assert s.persisted == 0 and s.uncertain is True
    assert s.requested == 1 and s.last_error == -EIO
    assert fs.files[".allowlist"]["gen"] == 1  # published but uncertain
    fs.fail_op = None
    s.run_worker()
    s.run_all()
    assert s.persisted == 1 and s.uncertain is False
    assert fs.files[".allowlist"]["gen"] == 1

    # 6. New request while retry is pending must not be dropped or duplicated.
    fs = FakeFS()
    fs.files[".allowlist"] = {"gen": 0, "profiles": {}}
    fs.fail_op = "create"
    s = Scheduler(fs)
    s.set_profile(10001, {"allow_su": True})
    s.run_all()
    assert s.retry_scheduled and s.worker_active
    assert s.set_profile(10002, {"allow_su": True}) is True
    assert s.requested == 2 and s.persisted == 0
    assert fs.events.count("queue_bridge") == 1  # no duplicate bridge
    fs.fail_op = None
    s.run_worker()  # consume the delayed retry slot
    s.run_all()
    assert s.persisted == s.requested == 2
    assert set(fs.files[".allowlist"]["profiles"].keys()) == {10001, 10002}

    # Bounded exponential backoff.
    fs = FakeFS()
    fs.fail_op = "create"
    s = Scheduler(fs)
    s.set_profile(10001, {"allow_su": True})
    delays = []
    for _ in range(12):
        s.run_all()
        delays.append(s.retry_delay_ms)
        s.run_worker()  # consume retry slot and try again
        s.run_all()
    assert delays[0] == 100 and delays[1] == 200 and delays[-1] == 30000
    assert all(d <= 30000 for d in delays)

    # PID1 bridge open failure retains dirty and schedules retry.
    fs = FakeFS()
    fs.open_dir_fail = -13
    s = Scheduler(fs)
    s.set_profile(10001, {"allow_su": True})
    s.run_all()
    assert s.persisted == 0 and s.requested == 1
    assert s.retry_scheduled
    fs.open_dir_fail = None
    s.run_worker()
    s.run_all()
    assert s.persisted == 1

    # 7. Quiesce while bridge is still pending drains bridge + worker + latest gen.
    fs = FakeFS()
    s = Scheduler(fs)
    s.set_profile(10001, {"allow_su": True})
    assert s.bridge_inflight and s.requested == 1 and s.persisted == 0
    assert s.quiesce() == 0
    assert s.drained() and s.requested == s.persisted == 1
    assert fs.files[".allowlist"]["gen"] == 1
    # repeated quiesce is idempotent
    assert s.quiesce() == 0
    # gate rejects writes after quiesce
    assert s.set_profile(10002, {"allow_su": True}) is False
    assert s.requested == 1

    # 8. Quiesce while worker is running: quiesce_start sets gate, worker drains
    #    already-admitted generation and then quiesce completes.
    fs = FakeFS()
    s = Scheduler(fs)
    s.set_profile(10001, {"allow_su": True})
    s.run_bridge()
    assert s.worker_active
    original_write = fs.write_and_fsync_tmp
    concurrent = {"done": False}

    def write_then_quiesce(tmp, payload):
        ret = original_write(tmp, payload)
        if payload["gen"] == 1 and not concurrent["done"]:
            concurrent["done"] = True
            s.quiesce_start()
        return ret

    fs.write_and_fsync_tmp = write_then_quiesce
    s.run_worker()
    assert concurrent["done"]
    assert s.quiescing is True
    assert s.quiesce_finish() == 0
    assert s.drained() and s.requested == s.persisted == 1
    assert fs.files[".allowlist"]["gen"] == 1

    # 9. Dirty generation exists when quiesce starts: must persist before success.
    fs = FakeFS()
    s = Scheduler(fs)
    s.set_profile(10001, {"allow_su": True})
    assert s.requested == 1 and s.persisted == 0
    result = s.quiesce()
    assert result == 0
    assert s.requested == s.persisted == 1
    assert fs.files[".allowlist"]["gen"] == 1
    assert s.drained()

    # 9b. Quiesce with a pending delayed retry slot cancels the long backoff,
    #     immediately retries, and drains dirty generation.
    fs = FakeFS()
    fs.fail_op = "create"
    s = Scheduler(fs)
    s.set_profile(10001, {"allow_su": True})
    s.run_all()
    assert s.retry_scheduled and s.worker_active
    fs.fail_op = None
    assert s.quiesce() == 0
    assert s.drained() and s.requested == s.persisted == 1
    assert fs.files[".allowlist"]["gen"] == 1

    # 9c. Quiesce must not complete while an admitted writer is still active;
    #     timeout reopens the gate instead of permanently stopping service.
    fs = FakeFS()
    s = Scheduler(fs)
    assert s.begin_writer()
    assert s.quiesce(max_steps=2) == -EBUSY
    assert s.quiescing is False and s.active_writers == 1
    s.end_writer()
    assert s.quiesce() == 0

    # 10. Quiesce timeout on persistent write failure returns -EBUSY, preserves
    #     dirty state, reopens writer gate, and normal persistence recovers.
    fs = FakeFS()
    fs.files[".allowlist"] = {"gen": 0, "profiles": {}}
    fs.fail_op = "write"
    s = Scheduler(fs)
    s.set_profile(10001, {"allow_su": True})
    assert s.quiesce(max_steps=8) == -EBUSY
    assert s.quiescing is False
    assert s.requested == 1 and s.persisted == 0
    assert fs.files[".allowlist"]["gen"] == 0
    assert s.worker_active and s.retry_scheduled
    # A new profile update is accepted again after rollback.
    assert s.set_profile(10002, {"allow_su": True}) is True
    assert s.requested == 2
    fs.fail_op = None
    s.run_worker()  # consume retry slot
    s.run_all()
    assert s.persisted == s.requested == 2
    assert fs.files[".allowlist"]["gen"] == 2

    # 11. Observer quiesce failure: lifecycle must not have quiesced allowlist,
    #     so allowlist keeps working and persists later updates.
    supercall_deps = parse_string_array(SUPERCALL_C, "ksu_supercall_deps")
    throne_deps = parse_string_array(THRONE_C, "ksu_throne_deps")
    observer_deps = parse_string_array(OBSERVER_C, "ksu_observer_deps")
    ksud_deps = parse_string_array(KSUD_C, "ksu_ksud_deps")
    syscall_late = parse_string_array(SYSCALL_C, "ksu_syscall_manager_deps_late")
    deps = {
        "syscall": syscall_late,
        "supercall": supercall_deps,
        "throne_tracker": throne_deps,
        "observer": observer_deps,
        "ksud": ksud_deps,
    }
    late_order = reverse_topo_order([
        "feature", "sulog", "lsm_hook", "selinux_hide", "avc_spoof",
        "supercall", "extension", "allowlist", "mount_hide", "syscall",
        "throne_tracker", "observer", "file_wrapper",
    ], deps)
    assert late_order.index("observer") < late_order.index("allowlist")
    executed = []
    triggered_allowlist_quiesce = False
    for name in late_order:
        executed.append(name)
        if name == "observer":
            # Observer refuses quiesce and restores its own state.
            break
        if name == "allowlist":
            triggered_allowlist_quiesce = True
            break
    assert not triggered_allowlist_quiesce
    assert "allowlist" not in executed

    fs = FakeFS()
    s = Scheduler(fs)
    assert s.set_profile(10001, {"allow_su": True}) is True
    s.run_all()
    fs.events.clear()
    assert s.set_profile(10002, {"allow_su": True}) is True
    s.run_all()
    assert s.requested == s.persisted == 2
    assert fs.files[".allowlist"]["gen"] == 2

    # 12. With all writers stopped, allowlist drains and can safely exit.
    fs = FakeFS()
    s = Scheduler(fs)
    s.set_profile(10001, {"allow_su": True})
    s.set_profile(10002, {"allow_su": False})
    assert s.quiesce() == 0
    assert s.active_writers == 0 and s.drained()
    assert s.requested == s.persisted == 2
    assert fs.files[".allowlist"]["gen"] == 2
    s.exit_after_quiesce()
    assert s.exited

    # Format compatibility constants are unchanged.
    src = ALLOWLIST_C.read_text()
    assert "#define FILE_MAGIC 0x7f4b5355" in src
    assert "#define FILE_FORMAT_VERSION 4" in src
    assert 'KERNEL_SU_ALLOWLIST_NAME ".allowlist"' in src
    print("scheduler/file/lifecycle simulation: PASS")
    print("NOTE: simulation only; does not prove real kernel concurrency or VFS/F2FS safety")


if __name__ == "__main__":
    static_checks()
    simulation_tests()
    sys.exit(0)
