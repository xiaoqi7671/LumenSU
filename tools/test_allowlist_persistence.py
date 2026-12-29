#!/usr/bin/env python3
"""Host-side static checks and simulation for LumenSU allowlist persistence v1.

This does not compile or load the kernel module.  It verifies source-level
invariants that can be checked from the repository and runs a deterministic
model of the single-flight bridge/worker state machine and the atomic file
publish protocol.
"""

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
ALLOWLIST_C = ROOT / "kernel/policy/allowlist.c"
DISPATCH_C = ROOT / "kernel/supercall/dispatch.c"


def static_checks():
    src = ALLOWLIST_C.read_text()
    dispatch = DISPATCH_C.read_text()

    def body(name, text=src):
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

    bridge = body("static void ksu_allowlist_bridge_cb(")
    for forbidden in ("kernel_write", "vfs_fsync", "vfs_rename", "vfs_unlink",
                      "persist_allow_list_batch"):
        assert forbidden not in bridge, f"PID1 bridge must not call {forbidden}"
    assert "filp_open(KERNEL_SU_ALLOWLIST_DIR" in bridge
    assert "override_creds(ksu_cred)" in bridge

    write_fn = body("static int write_allow_list(")
    assert "ksu_uid_policy_mutex" not in write_fn
    assert "vfs_fsync(fp, 0)" in write_fn

    persist_fn = body("static int persist_allow_list_batch(")
    assert "replace_allow_list(fp, dir_file)" in persist_fn
    assert "unlink_allow_list_tmp(fp, dir_file)" in persist_fn
    assert "vfs_fsync(dir_file, 0)" in persist_fn
    assert "state_uncertain = true" in persist_fn

    open_fn = body("static struct file *allowlist_open_in_dir(")
    assert "file_open_root" in open_fn
    assert "KERNEL_VERSION(5, 14, 0)" in open_fn

    worker = body("static void ksu_allowlist_worker(")
    assert "allowlist_take_snapshot" in worker
    assert "persist_allow_list_batch" in worker
    assert "override_creds(ksu_cred)" in worker
    assert "requested_generation" in worker
    assert "persisted_generation" in worker

    quiesce = body("static int ksu_allowlist_quiesce(")
    assert "ever_queued" not in src
    assert "KSU_ALLOWLIST_QUIESCE_TIMEOUT_MS" in quiesce
    assert "return -EBUSY" in quiesce
    assert "ksu_allowlist_quiescing = false" in quiesce

    assert "ksu_persistent_allow_list();" not in dispatch
    assert "ksu_mark_running_process();" in dispatch

    # Only real persistence mutations bump generation.
    assert src.count("allowlist_note_persist_locked();") == 3
    assert "atomic64_inc(&ksu_allowlist_requested_generation)" in body(
        "static void allowlist_note_persist_locked(")

    # Every mutation path reaches a centralized request call.
    set_fn = body("static int __ksu_set_app_profile(")
    assert "allowlist_note_persist_locked" in set_fn
    assert "ksu_persistent_allow_list()" in set_fn
    prune = body("void ksu_prune_allowlist(")
    assert "allowlist_note_persist_locked" in prune
    assert "ksu_persistent_allow_list()" in prune
    load = body("void ksu_load_allow_list(")
    assert "__ksu_set_app_profile(&profile, false)" in load
    assert "allowlist_note_persist_locked" in load
    assert "ksu_persistent_allow_list()" in load
    print("static source checks: PASS")


class FakeFS:
    def __init__(self):
        self.files = {}
        self.dir = set()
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


def normalize_profile(uid, data):
    # The kernel normalizes padding; all semantic fields participate here.
    return (int(uid), tuple(sorted((str(k), data.get(k)) for k in data if k != "padding")))


class Scheduler:
    """Model of allowlist.c bridge / single-flight worker / quiesce."""

    def __init__(self, fs):
        self.fs = fs
        self.profiles = {}
        self.requested = 0
        self.persisted = 0
        self.bridge_inflight = False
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

    def set_profile(self, uid, data, persist=True):
        key = normalize_profile(uid, data)
        changed = self.profiles.get(uid) != key
        if changed:
            self.profiles[uid] = key
            if persist:
                self.requested += 1
        if changed and persist:
            self.request_persist()
        return changed

    def request_persist(self):
        if self.quiescing:
            return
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
        if self.quiescing or self.worker_active:
            return
        self.retry_delay_ms = self.backoff()
        self.worker_active = True
        self.retry_scheduled = True
        self.fs.events.append(("queue_retry", self.retry_delay_ms))

    def run_bridge(self):
        assert self.bridge_inflight
        if self.quiescing:
            self.bridge_inflight = False
            return
        fd, err = self.fs.open_dir()
        if self.quiescing:
            self.bridge_inflight = False
            return
        if fd is None:
            self.last_error = err
            self.bridge_inflight = False
            self.schedule_retry()
            return
        self.dir_fd = fd
        self.dir_open = True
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
        if self.quiescing:
            self.worker_active = False
            self.worker_running = False
            self.dir_open = False
            self.dir_fd = None
            return
        if not self.dir_open:
            # delayed retry slot hands control to bridge
            self.worker_active = False
            self.worker_running = False
            self.retry_scheduled = False
            self.request_persist()
            return

        failed = False
        err = 0
        while not self.quiescing and self.requested > self.persisted:
            snapshot = self.take_snapshot()
            if self.quiescing:
                break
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
            if self.bridge_inflight:
                self.run_bridge()
            elif (self.worker_active and not self.worker_running and
                  not self.retry_scheduled):
                self.run_worker()
            else:
                break
        assert not self.bridge_inflight and not self.worker_running

    def quiesce(self, bridge_stuck=False, worker_stuck=False):
        self.quiescing = True
        if self.worker_active and not self.worker_running:
            self.worker_active = False
            self.retry_scheduled = False
        if self.dir_open and not self.worker_running and not bridge_stuck:
            self.dir_open = False
            self.dir_fd = None
        if bridge_stuck or worker_stuck:
            self.quiescing = False
            self.request_persist()
            return -16  # -EBUSY
        if not (self.bridge_inflight or self.worker_active or self.worker_running):
            return 0
        # Drain available callbacks in model.
        if self.bridge_inflight:
            self.run_bridge()
        if self.worker_active and not self.worker_running:
            self.run_worker()
        return 0


def simulation_tests():
    # Duplicate profile: no generation bump, no disk write.
    fs = FakeFS()
    s = Scheduler(fs)
    assert s.set_profile(10001, {"allow_su": True}) is True
    s.run_all()
    fs.events.clear()
    assert s.set_profile(10001, {"allow_su": True}) is False
    assert s.requested == 1 and s.persisted == 1
    assert fs.events == []

    # Only persistence fields matter; duplicate normalized profile with different
    # padding is identical (normalize_profile ignores padding by construction).
    assert s.set_profile(10001, {"allow_su": True, "padding": "ignored"}) is False

    # Consecutive updates coalesce into a single bridge + worker and latest value.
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

    # Update while worker is writing: current batch then another batch; latest wins.
    fs = FakeFS()
    s = Scheduler(fs)
    s.set_profile(10001, {"allow_su": True})
    s.run_bridge()
    assert s.worker_active
    # Interleave an update after worker took snapshot gen=1.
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
    # The final rename must not be older than the latest generation.
    writes = [e[1] for e in fs.events if isinstance(e, tuple) and e[0] == "write"]
    assert writes == [1, 2], writes

    # Failure cases: old file stays until complete commit; dirty retained.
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
        # clear fault, retry slot -> bridge -> worker succeeds
        fs.fail_op = None
        s.run_worker()  # retry slot has no dir_file, hands to bridge
        s.run_all()
        assert s.persisted == 1 and s.retry_delay_ms == 100
        assert fs.files[".allowlist"]["gen"] == 1

    # Directory fsync failure after rename: state uncertain, not persisted.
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

    # PID1 bridge open failure retains dirty, schedules retry.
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

    # Quiesce drains pending bridge/worker; repeated quiesce is idempotent and
    # no new bridge is queued after quiescing.
    fs = FakeFS()
    s = Scheduler(fs)
    s.set_profile(10001, {"allow_su": True})
    assert s.bridge_inflight
    assert s.quiesce() == 0
    assert s.bridge_inflight is False
    assert s.quiesce() == 0
    s.set_profile(10002, {"allow_su": True})
    assert not s.bridge_inflight and not s.worker_active

    # Quiesce timeout/refusal: bridge stuck -> -EBUSY, rollback reschedules.
    fs = FakeFS()
    s = Scheduler(fs)
    s.set_profile(10001, {"allow_su": True})
    assert s.quiesce(bridge_stuck=True) == -16
    assert s.quiescing is False
    assert s.bridge_inflight
    s.run_bridge()
    s.run_all()
    assert s.persisted == 1

    # Format compatibility constants are unchanged.
    src = ALLOWLIST_C.read_text()
    assert "#define FILE_MAGIC 0x7f4b5355" in src
    assert "#define FILE_FORMAT_VERSION 4" in src
    assert 'KERNEL_SU_ALLOWLIST_NAME ".allowlist"' in src
    print("scheduler/file/lifecycle simulation: PASS")


if __name__ == "__main__":
    static_checks()
    simulation_tests()
    sys.exit(0)