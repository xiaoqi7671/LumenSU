#!/usr/bin/env python3
"""Host-side static checks and deterministic model for the allowlist dual-slot backend.

IMPORTANT: This script performs source assertions and a Python state-machine/VFS
model only. It does NOT compile or load the kernel module and cannot prove real
kernel concurrency, workqueue timing, VFS/F2FS durability or vendor KMI behavior.
"""

import pathlib
import re
import struct
import zlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
ALLOWLIST_C = ROOT / "kernel/policy/allowlist.c"
PERSIST_H = ROOT / "kernel/policy/allowlist_persistence.h"
BACKEND_C = ROOT / "kernel/policy/allowlist_f2fs_dual_slot.c"
KBUILD = ROOT / "kernel/Kbuild"

MAGIC = 0x4B53554C
VERSION = 1
MAX_PROFILES = 4096
PROFILE_SIZE = 784
HEADER = struct.Struct("<IIQIIQ")
CAPACITY = HEADER.size + MAX_PROFILES * PROFILE_SIZE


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


def static_checks():
    src = ALLOWLIST_C.read_text()
    header = PERSIST_H.read_text()
    backend = BACKEND_C.read_text()

    assert "policy/allowlist_persistence.h" in src
    assert "policy/allowlist_f2fs_dual_slot.o" in KBUILD.read_text()
    for old in ("KERNEL_SU_ALLOWLIST", "FILE_MAGIC", "FILE_FORMAT_VERSION",
                "replace_allow_list", "unlink_allow_list_tmp",
                "vfs_sync_file", "vfs_rename", "vfs_unlink"):
        assert old not in src, f"old rename/temp-file persistence remains: {old}"

    persist = body("static int persist_allow_list_batch(", src)
    assert "ops->save" in persist
    assert "durable" in persist
    worker = body("static void ksu_allowlist_worker(", src)
    assert "persist_allow_list_batch" in worker
    assert "snapshot_gen" in worker
    assert "save_result" in worker
    assert "requested_generation" in worker and "persisted_generation" in worker
    load = body("void ksu_load_allow_list(", src)
    assert "ops->load" in load
    assert "__ksu_set_app_profile(&profile, false)" in load
    assert "ksu_allowlist_persisted_generation" in load
    assert "recovered_older_generation" in load
    init = body("void __init ksu_allowlist_init(", src)
    assert "ops->init" in init
    exit_fn = body("void ksu_allowlist_exit(", src)
    assert "ops->exit" in exit_fn
    bridge = body("static void ksu_allowlist_bridge_cb(", src)
    for forbidden in ("kernel_write", "vfs_fsync", "vfs_rename", "vfs_unlink"):
        assert forbidden not in bridge
    assert "KSU_ALLOWLIST_SLOT_DIR_PATH" in bridge
    assert "allowlist_writer_begin" in body("int ksu_set_app_profile(", src)
    assert "allowlist_writer_end" in body("int ksu_set_app_profile(", src)
    assert src.count("allowlist_note_persist_locked();") == 3

    assert "KSU_ALLOWLIST_SLOT_DIR_PATH" in header
    assert "struct ksu_allowlist_persistence_ops" in header
    info = body("static const struct ksu_allowlist_persistence_info ksu_allowed_info", backend)
    assert "sync_may_trigger_checkpoint = true" in info
    assert "KSU_ALLOWLIST_PERSIST_CAP_NO_DIR_FSYNC" in info
    load_fn = body("static int ksu_f2fs_dual_slot_load(", backend)
    assert "slot_a" not in load_fn and "slot_b" not in load_fn
    assert "generation" in load_fn and "checksum" in backend
    save_fn = body("static int ksu_f2fs_dual_slot_save(", backend)
    assert "vfs_fsync(fp, 0)" in save_fn
    assert "O_RDWR | O_NOFOLLOW" in save_fn
    assert "O_RDWR | O_CREAT" not in save_fn
    assert "vfs_rename" not in save_fn and "vfs_unlink" not in save_fn
    assert "state_uncertain" in save_fn and "durable" in save_fn
    assert "active_slot == 0" in save_fn
    assert "allowlist_f2fs_dual_slot.o" in KBUILD.read_text()
    print("static source checks: PASS")


def fnv1a64(data, h=1469598103934665603):
    for b in data:
        h ^= b
        h = (h * 1099511628211) & 0xFFFFFFFFFFFFFFFF
    return h


class DualSlotBackend:
    def __init__(self):
        self.slots = [None, None]
        self.active_slot = -1
        self.active_generation = 0
        self.created = [False, False]
        self.fresh = False
        self.fail_write = None
        self.fail_fsync = None
        self.corrupt = set()

    def ensure_layout(self):
        for i in range(2):
            if not self.created[i]:
                self.created[i] = True
                self.slots[i] = bytes(CAPACITY)
        if all(self.created) and all(self.slots[i] == bytes(CAPACITY) for i in range(2)):
            self.fresh = True

    def make_record(self, generation, profiles):
        payload = b"".join(p.ljust(PROFILE_SIZE, b"\0")[:PROFILE_SIZE] for p in profiles)
        assert len(payload) <= MAX_PROFILES * PROFILE_SIZE
        header = HEADER.pack(MAGIC, VERSION, generation, len(payload), PROFILE_SIZE, 0)
        digest = fnv1a64(header + payload)
        header = HEADER.pack(MAGIC, VERSION, generation, len(payload), PROFILE_SIZE, digest)
        return (header + payload).ljust(CAPACITY, b"\0")

    def validate(self, idx):
        raw = self.slots[idx]
        if raw is None:
            return None, -2
        if len(raw) != CAPACITY:
            return None, -5
        magic, ver, gen, plen, psize, digest = HEADER.unpack(raw[:HEADER.size])
        if magic != MAGIC or ver != VERSION or psize != PROFILE_SIZE:
            return None, -22
        if plen > MAX_PROFILES * PROFILE_SIZE or plen % PROFILE_SIZE:
            return None, -22
        if idx in self.corrupt:
            return None, -5
        payload = raw[HEADER.size:HEADER.size + plen]
        zero = HEADER.pack(MAGIC, VERSION, gen, plen, psize, 0)
        if fnv1a64(zero + payload) != digest:
            return None, -5
        return (gen, [payload[i:i + PROFILE_SIZE] for i in range(0, plen, PROFILE_SIZE)]), 0

    def load(self):
        self.ensure_layout()
        recs = [self.validate(i) for i in range(2)]
        valid = [(recs[i][0][0], i, recs[i][0][1]) for i in range(2) if recs[i][1] == 0]
        if not valid:
            if self.fresh:
                return {"state": "FRESH", "profiles": [], "generation": 0,
                        "slot": 2, "both_invalid": False, "recovered_older": False,
                        "errors": [recs[0][1], recs[1][1]]}
            return {"state": "BOTH_INVALID", "profiles": [], "generation": 0,
                    "slot": 2, "both_invalid": True, "recovered_older": False,
                    "errors": [recs[0][1], recs[1][1]]}
        # max generation; deterministic tie-break selects slot 0
        valid.sort(key=lambda x: (-x[0], x[1]))
        gen, slot, profiles = valid[0]
        self.active_slot = slot
        self.active_generation = gen
        other_valid = len(valid) == 2
        return {"state": "VALID" if other_valid else "FALLBACK_OLD",
                "profiles": profiles, "generation": gen, "slot": slot,
                "both_invalid": False,
                "recovered_older": len(valid) == 1,
                "same_gen_tie": len(valid) == 2 and valid[0][0] == valid[1][0],
                "errors": [recs[0][1], recs[1][1]]}

    def save(self, profiles, generation):
        if generation <= self.active_generation:
            return {"write": -117, "sync_attempted": False, "sync": 0,
                    "durable": False, "uncertain": False, "slot": self.active_slot}
        target = 1 if self.active_slot == 0 else 0
        record = self.make_record(generation, profiles)
        if self.fail_write == target:
            # interrupted write: only partial prefix lands, old active slot intact
            self.slots[target] = record[:100]
            return {"write": -5, "sync_attempted": False, "sync": 0,
                    "durable": False, "uncertain": False, "slot": target}
        self.slots[target] = record
        if self.fail_fsync == target:
            return {"write": 0, "sync_attempted": True, "sync": -5,
                    "durable": False, "uncertain": True, "slot": target}
        self.active_slot = target
        self.active_generation = generation
        self.fresh = False
        return {"write": 0, "sync_attempted": True, "sync": 0,
                "durable": True, "uncertain": False, "slot": target}


class CoreModel:
    """Mirrors the core generation/coalescing/quiesce/rollback state machine."""
    def __init__(self, backend):
        self.backend = backend
        self.requested = 0
        self.persisted = 0
        self.profiles = []
        self.dirty = False
        self.quiescing = False
        self.uncertain = False
        self.retries = 0

    def load(self):
        r = self.backend.load()
        self.profiles = r["profiles"]
        self.requested = r["generation"]
        self.persisted = r["generation"]
        self.dirty = False
        return r

    def mutate(self, profile):
        if self.quiescing:
            return False
        self.profiles.append(profile)
        self.requested += 1
        self.dirty = True
        return True

    def worker_once(self):
        if not self.dirty:
            return True
        snapshot = self.requested
        snapshot_profiles = list(self.profiles)
        r = self.backend.save(snapshot_profiles, snapshot)
        if r["uncertain"]:
            self.uncertain = True
        if r["write"] == 0 and r["durable"]:
            self.persisted = snapshot
            # coalesce: if a newer mutation arrived while saving, stay dirty
            self.dirty = self.requested > self.persisted
            return True
        self.retries += 1
        # failed save must not advance persisted generation
        assert self.persisted < snapshot
        return False

    def quiesce(self, attempts=1):
        self.quiescing = True
        for _ in range(attempts):
            if self.worker_once() and not self.dirty:
                return True
        return False

    def resume(self):
        self.quiescing = False
        return self.dirty


def sim_tests():
    # 1. fresh layout, first save to slot 0, second to slot 1, selection by generation
    b = DualSlotBackend(); c = CoreModel(b)
    r = c.load(); assert r["state"] == "FRESH" and r["generation"] == 0
    assert c.mutate(b"A"); assert c.worker_once(); assert c.persisted == 1
    assert b.active_slot == 0 and b.active_generation == 1
    assert c.mutate(b"B"); assert c.worker_once(); assert c.persisted == 2
    assert b.active_slot == 1 and b.active_generation == 2
    b2 = DualSlotBackend(); b2.slots = [b.slots[0], b.slots[1]]; b2.created = [True, True]
    r = b2.load(); assert r["generation"] == 2 and r["slot"] == 1 and r["state"] == "VALID"

    # 2. interrupted write of new slot recovers previous valid slot explicitly
    b = DualSlotBackend(); c = CoreModel(b); c.load()
    assert c.mutate(b"old"); assert c.worker_once()
    old = b.slots[0]
    assert c.mutate(b"new"); b.fail_write = 1
    assert not c.worker_once(); assert c.persisted == 1 and b.active_slot == 0
    b2 = DualSlotBackend(); b2.created = [True, True]
    b2.slots = [b.slots[0], b.slots[1]]
    r = b2.load()
    assert r["state"] == "FALLBACK_OLD" and r["generation"] == 1
    assert r["recovered_older"] is True and b2.slots[0] == old

    # 3. checksum corruption is rejected; old slot is selected and recovery flagged
    b = DualSlotBackend(); c = CoreModel(b); c.load()
    c.mutate(b"one"); c.worker_once(); c.mutate(b"two"); c.worker_once()
    b2 = DualSlotBackend(); b2.created = [True, True]; b2.slots = list(b.slots)
    b2.corrupt.add(1)
    r = b2.load()
    assert r["generation"] == 1 and r["slot"] == 0
    assert r["state"] == "FALLBACK_OLD" and r["recovered_older"] is True

    # 4. same generation in both slots picks slot 0 deterministically
    b = DualSlotBackend(); b.created = [True, True]
    b.slots[0] = b.make_record(7, [b"x"]); b.slots[1] = b.make_record(7, [b"y"])
    r = b.load(); assert r["generation"] == 7 and r["slot"] == 0 and r["same_gen_tie"]

    # 5. backend refuses generation rollback
    b = DualSlotBackend(); c = CoreModel(b); c.load()
    assert c.mutate(b"one") and c.worker_once() and c.mutate(b"two") and c.worker_once()
    r = b.save([b"stale"], 1)
    assert r["write"] == -117 and not r["durable"]
    assert b.active_generation == 2

    # 6. repeated updates and coalescing: save snapshot 2 while snapshot 3 queued
    b = DualSlotBackend(); c = CoreModel(b); c.load()
    c.mutate(b"a"); c.mutate(b"b")  # both coalesced into generation 2
    assert c.requested == 2 and c.worker_once() and c.persisted == 2
    assert c.requested == 2 and not c.dirty
    c.mutate(b"c"); c.mutate(b"d")
    snap = c.requested
    b.save(list(c.profiles), snap)
    c.persisted = snap
    c.requested += 1  # new mutation arrived after snapshot
    c.dirty = c.requested > c.persisted
    assert c.worker_once() and c.persisted == c.requested

    # 7. persistence write failure retries without advancing persisted gen
    b = DualSlotBackend(); c = CoreModel(b); c.load()
    c.mutate(b"x"); b.fail_write = 0
    assert not c.worker_once(); assert c.persisted == 0 and c.dirty and c.retries == 1
    b.fail_write = None
    assert c.worker_once(); assert c.persisted == 1

    # 8. fsync failure is not conflated with generation persistence
    b = DualSlotBackend(); c = CoreModel(b); c.load()
    c.mutate(b"x"); b.fail_fsync = 0
    assert not c.worker_once(); assert c.persisted == 0
    assert c.uncertain and b.active_generation == 0 and c.retries == 1
    # retry goes to the other slot with the same generation and succeeds
    b.fail_fsync = None
    assert c.worker_once(); assert c.persisted == 1 and b.active_generation == 1

    # 9. quiesce waits for latest generation; failure rolls back and resume retries
    b = DualSlotBackend(); c = CoreModel(b); c.load()
    c.mutate(b"x"); b.fail_write = 0
    assert not c.quiesce(attempts=1)
    assert c.quiescing and c.persisted == 0 and c.dirty
    assert not c.mutate(b"y")  # admission blocked during quiesce
    c.resume(); b.fail_write = None
    assert c.worker_once() and c.persisted == 1
    assert c.quiesce(attempts=1) and c.persisted == c.requested == 1

    # 10. both invalid returns safe empty state, never claims old generation
    b = DualSlotBackend(); b.created = [True, True]
    b.slots = [b"garbage", b"garbage"]
    r = b.load()
    assert r["state"] == "BOTH_INVALID" and r["profiles"] == [] and r["generation"] == 0
    assert r["both_invalid"] and r["slot"] == 2
    c = CoreModel(b); c.load(); assert c.persisted == 0 and c.requested == 0
    # recovery after both-invalid starts at generation 1 again, writing slot 0
    c.mutate(b"recover"); assert c.worker_once() and c.persisted == 1
    assert b.active_slot == 0 and b.active_generation == 1

    # 11. model format capacity/header layout check
    b = DualSlotBackend(); b.created = [True, True]
    rec = b.make_record(3, [b"p" * PROFILE_SIZE])
    assert len(rec) == CAPACITY
    magic, ver, gen, plen, psize, digest = HEADER.unpack(rec[:HEADER.size])
    assert (magic, ver, gen, plen, psize) == (MAGIC, VERSION, 3, PROFILE_SIZE, PROFILE_SIZE)
    payload = rec[HEADER.size:] # fixed capacity includes trailing zero padding
    zero = HEADER.pack(MAGIC, VERSION, gen, plen, psize, 0)
    assert fnv1a64(zero + payload[:plen]) == digest
    print("dual-slot format and persistence state-machine simulation: PASS")


if __name__ == "__main__":
    static_checks()
    sim_tests()
    print("NOTE: host model only; kernel build/F2FS behavior must be verified by CI and device")
