#!/usr/bin/env python3
"""Host-side static checks and deterministic models for the allowlist dual-slot backend.

This script verifies source-level invariants and Python models of the fixed-slot
format, legacy migration, sparse initialization and persistence state machine.
It does NOT compile or load the kernel module and cannot prove real kernel
concurrency, VFS/F2FS durability or vendor KMI behavior.
"""

import pathlib
import re
import struct

ROOT = pathlib.Path(__file__).resolve().parent.parent
ALLOWLIST_C = ROOT / "kernel/policy/allowlist.c"
PERSIST_H = ROOT / "kernel/policy/allowlist_persistence.h"
BACKEND_C = ROOT / "kernel/policy/allowlist_f2fs_dual_slot.c"
APP_PROFILE_H = ROOT / "kernel/include/uapi/app_profile.h"
KBUILD = ROOT / "kernel/Kbuild"

MAGIC = 0x4B53554C
VERSION = 1
MAX_PROFILES = 4096
PROFILE_SIZE = 784
HEADER = struct.Struct("<IIQIIQ")
CAPACITY = HEADER.size + MAX_PROFILES * PROFILE_SIZE

LEGACY_MAGIC = 0x7F4B5355
LEGACY_MIN_VERSION = 2
LEGACY_MAX_VERSION = 4
LEGACY_PRE_V4_PROFILE_SIZE = 776

FNV_OFFSET = 0xCBF29CE484222325
FNV_PRIME = 0x100000001B3
MASK64 = 0xFFFFFFFFFFFFFFFF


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


def fnv1a64(data, h=FNV_OFFSET):
    for b in data:
        h ^= b
        h = (h * FNV_PRIME) & MASK64
    return h


def slot_checksum(payload=b"", generation=3, profile_size=PROFILE_SIZE):
    """Checksum covers zeroed-checksum header + payload; never file padding."""
    header = HEADER.pack(MAGIC, VERSION, generation, len(payload),
                         profile_size, 0)
    return fnv1a64(header + payload)


def static_checks():
    src = ALLOWLIST_C.read_text()
    header = PERSIST_H.read_text()
    backend = BACKEND_C.read_text()
    app_header = APP_PROFILE_H.read_text()

    assert "policy/allowlist_persistence.h" in src
    assert "policy/allowlist_f2fs_dual_slot.o" in KBUILD.read_text()
    for old in ("KERNEL_SU_ALLOWLIST", "FILE_MAGIC", "FILE_FORMAT_VERSION",
                "replace_allow_list", "unlink_allow_list_tmp",
                "vfs_sync_file", "vfs_rename", "vfs_unlink"):
        assert old not in src, f"old rename/temp-file persistence remains: {old}"

    # FNV-1a constants and coverage must match the Python model.
    assert re.search(r"#define KSU_ALLOWLIST_FNV_OFFSET\s+0xcbf29ce484222325ULL",
                     backend)
    assert re.search(r"#define KSU_ALLOWLIST_FNV_PRIME\s+0x100000001b3ULL",
                     backend)
    self_text = pathlib.Path(__file__).read_text()
    m = re.search(r"^FNV_OFFSET = (0x[0-9a-fA-F]+)", self_text, re.M)
    assert m and int(m.group(1), 16) == FNV_OFFSET
    m = re.search(r"^FNV_PRIME = (0x[0-9a-fA-F]+)", self_text, re.M)
    assert m and int(m.group(1), 16) == FNV_PRIME
    fnv_fn = body("static u64 ksu_allowlist_fnv_update(", backend)
    assert "hash ^= *p++;" in fnv_fn
    assert "hash *= KSU_ALLOWLIST_FNV_PRIME;" in fnv_fn
    checksum_fn = body("static u64 ksu_allowlist_slot_checksum(", backend)
    assert "zero.checksum = 0;" in checksum_fn
    assert "sizeof(zero)" in checksum_fn
    assert "payload, payload_len" in checksum_fn
    assert "CAPACITY" not in checksum_fn and "padding" not in checksum_fn
    assert "KSU_APP_PROFILE_VER 4" in app_header
    assert "KSU_MAX_PACKAGE_NAME 256" in app_header

    # Persistence Backend and core state machine preserved.
    persist = body("static int persist_allow_list_batch(", src)
    assert "ops->save" in persist and "durable" in persist
    worker = body("static void ksu_allowlist_worker(", src)
    assert "persist_allow_list_batch" in worker
    assert "snapshot_gen" in worker and "save_result" in worker
    assert "requested_generation" in worker and "persisted_generation" in worker
    load = body("void ksu_load_allow_list(", src)
    assert "ops->load" in load
    assert "KSU_ALLOWLIST_LOAD_MIGRATION_FAILED" in load
    assert "ksu_allowlist_state_uncertain = true" in load
    assert "ksu_allowlist_persisted_generation" in load
    assert "__ksu_set_app_profile(&profile, false)" in load
    assert "allowlist_writer_begin" in load and "allowlist_writer_end" in load
    init = body("void __init ksu_allowlist_init(", src)
    assert "ops->init" in init
    exit_fn = body("void ksu_allowlist_exit(", src)
    assert "ops->exit" in exit_fn
    bridge = body("static void ksu_allowlist_bridge_cb(", src)
    for forbidden in ("kernel_write", "vfs_fsync", "vfs_rename", "vfs_unlink"):
        assert forbidden not in bridge
    assert "KSU_ALLOWLIST_SLOT_DIR_PATH" in bridge
    assert src.count("allowlist_note_persist_locked();") == 3

    # Legacy migration invariants.
    assert 'KSU_LEGACY_ALLOWLIST_PATH "/data/adb/ksu/.allowlist"' in backend
    assert "KSU_LEGACY_ALLOWLIST_MAGIC 0x7f4b5355U" in backend
    assert "KSU_LEGACY_ALLOWLIST_PRE_V4_PROFILE_SIZE 776U" in backend
    assert "struct ksu_legacy_app_profile_pre_v4" in backend
    legacy_read = body("static int ksu_legacy_read_all(", backend)
    assert "KSU_LEGACY_ALLOWLIST_PATH" in legacy_read
    assert "O_RDONLY | O_NOFOLLOW" in legacy_read
    assert "O_TRUNC" not in legacy_read and "O_CREAT" not in legacy_read
    assert "S_ISREG" in legacy_read
    assert "KSU_LEGACY_ALLOWLIST_MAGIC" in legacy_read
    assert "KSU_LEGACY_ALLOWLIST_MIN_VERSION" in legacy_read
    assert "KSU_LEGACY_ALLOWLIST_MAX_VERSION" in legacy_read
    assert "%" in legacy_read and "record_size" in legacy_read
    assert "KSU_ALLOWLIST_MAX_PROFILES" in legacy_read
    assert "ksu_slot_read_exact" in legacy_read
    assert "ksu_legacy_profile_boundary_valid" in legacy_read
    migrate = body("static int ksu_f2fs_try_migrate_legacy(", backend)
    assert "ksu_legacy_read_all" in migrate
    assert "ksu_f2fs_dual_slot_save" in migrate
    assert "save_result.durable" in migrate
    assert "ksu_slot_validate" in migrate
    assert "KSU_ALLOWLIST_LOAD_MIGRATED" in migrate
    assert "KSU_ALLOWLIST_LOAD_MIGRATION_FAILED" in migrate
    assert "vfs_unlink" not in migrate and "vfs_truncate" not in migrate
    load_fn = body("static int ksu_f2fs_dual_slot_load(", backend)
    assert "best_slot == 2" in load_fn
    assert "ksu_f2fs_try_migrate_legacy" in load_fn
    assert load_fn.index("ksu_f2fs_try_migrate_legacy") > load_fn.index("best_slot == 2")

    # Sparse initialization invariants.
    assert "zero_fill" not in backend
    ensure_file = body("static int ksu_slot_ensure_file(", backend)
    assert "vfs_truncate" in ensure_file
    assert "vfs_fsync" not in ensure_file
    assert "KSU_ALLOWLIST_SLOT_CAPACITY" in ensure_file
    validate_fn = body("static int ksu_slot_validate(", backend)
    assert "i_size_read" in validate_fn
    assert "KSU_ALLOWLIST_SLOT_CAPACITY" in validate_fn
    save_fn = body("static int ksu_f2fs_dual_slot_save(", backend)
    assert "vfs_fsync(fp, 0)" in save_fn
    assert "vfs_truncate" in save_fn
    assert "O_RDWR | O_NOFOLLOW" in save_fn
    assert "O_RDWR | O_CREAT" not in save_fn
    assert "state_uncertain" in save_fn and "durable" in save_fn
    info = body("static const struct ksu_allowlist_persistence_info ksu_allowed_info",
                backend)
    assert "KSU_ALLOWLIST_PERSIST_CAP_NO_DIR_FSYNC" in info
    assert "sync_may_trigger_checkpoint = true" in info
    assert "struct ksu_allowlist_persistence_ops" in header
    print("static source checks: PASS")


def test_fnv_vectors():
    assert HEADER.size == 32
    # Standard FNV-1a 64-bit vectors (independent of this Python implementation).
    assert fnv1a64(b"") == 0xCBF29CE484222325
    assert fnv1a64(b"a") == 0xAF63DC4C8601EC8C
    assert fnv1a64(b"foobar") == 0x85944171F73967E8
    assert fnv1a64(b"hello") == 0xA430D84680AABD0B

    # Fixed slot-checksum vectors.  Coverage is zeroed-checksum packed header
    # plus exactly payload_length bytes; file padding / unused slot capacity
    # is explicitly excluded.
    one_zero = bytes(PROFILE_SIZE)
    two_pattern = bytes((i * 37 + 11) & 0xFF for i in range(2 * PROFILE_SIZE))
    assert slot_checksum(b"", generation=3) == 0xF37886A894BAB137
    assert slot_checksum(one_zero, generation=3) == 0x573703CE4AEEBD82
    assert slot_checksum(two_pattern, generation=3) == 0x3AC44F24A714E3C1
    assert slot_checksum(bytes(range(16)), generation=3) == 0x98797E1B2C19C407

    # Header + payload with the checksum field zeroed is the exact coverage;
    # trailing capacity bytes are not part of the checksum input.
    record = struct.pack("<IIQIIQ", MAGIC, VERSION, 3, len(two_pattern),
                         PROFILE_SIZE, 0) + two_pattern
    assert fnv1a64(record) == 0x3AC44F24A714E3C1


def make_profile(version=4, key=b"com.example.app", uid=1000,
                 allow_su=False, domain=b"u:r:ksu:s0", flags=0):
    raw = bytearray(PROFILE_SIZE)
    struct.pack_into("<I", raw, 0, version)
    assert len(key) < 256
    raw[4:4 + len(key)] = key
    raw[4 + len(key)] = 0
    struct.pack_into("<i", raw, 260, uid)
    raw[264] = 1 if allow_su else 0
    if allow_su:
        raw[272] = 0  # rp_config.use_default
        # root_profile starts at offset 536
        struct.pack_into("<ii", raw, 536, 0, 0)
        struct.pack_into("<I", raw, 544, 0)
        domain_off = 536 + 168
        raw[domain_off:domain_off + len(domain)] = domain
        raw[domain_off + len(domain)] = 0
        struct.pack_into("<i", raw, 536 + 232, 0)  # namespaces
        struct.pack_into("<Q", raw, 536 + 240, flags)
    if version < 4:
        return bytes(raw[:LEGACY_PRE_V4_PROFILE_SIZE])
    return bytes(raw)


class LegacyError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def parse_legacy(data):
    if len(data) < 8:
        raise LegacyError(-117)  # EUCLEAN
    magic, version = struct.unpack_from("<II", data, 0)
    if magic != LEGACY_MAGIC:
        raise LegacyError(-22)  # EINVAL
    if not (LEGACY_MIN_VERSION <= version <= LEGACY_MAX_VERSION):
        raise LegacyError(-95)  # EOPNOTSUPP
    record_size = (LEGACY_PRE_V4_PROFILE_SIZE if version < 4
                   else PROFILE_SIZE)
    remaining = len(data) - 8
    if remaining % record_size:
        raise LegacyError(-117)
    count = remaining // record_size
    if count > MAX_PROFILES:
        raise LegacyError(-7)  # E2BIG
    profiles = []
    for idx in range(count):
        rec = data[8 + idx * record_size:8 + (idx + 1) * record_size]
        raw = rec.ljust(PROFILE_SIZE, b"\0")
        ver = struct.unpack_from("<I", raw, 0)[0]
        if ver != version:
            raise LegacyError(-117)
        key_len = raw[4:260].find(b"\0")
        if key_len < 0:
            raise LegacyError(-117)
        allow_su = bool(raw[264])
        if allow_su:
            groups_count = struct.unpack_from("<I", raw, 544)[0]
            if groups_count > 32:
                raise LegacyError(-117)
            domain = raw[704:768]
            dlen = domain.find(b"\0")
            if dlen <= 0:
                raise LegacyError(-117)
        # Convert v2/v3 into current layout and apply old migration rules.
        out = bytearray(raw)
        if allow_su:
            if version == 2 and raw[704:768].split(b"\0", 1)[0] == b"u:r:su:s0":
                out[704:704 + 11] = b"u:r:ksu:s0\0"
            if version < 4:
                struct.pack_into("<Q", out, 776, 1)  # FLAG_KSU_NO_NEW_PRIVS
        struct.pack_into("<I", out, 0, 4)
        profiles.append(bytes(out))
    return version, profiles


class LegacyPreservedError(Exception):
    pass


class DualSlotBackend:
    """Models slots, legacy migration and save/fsync status separation."""

    def __init__(self):
        # None = absent; otherwise full CAPACITY byte string (mostly sparse
        # logically; tests treat it as fixed-capacity payload container).
        self.slots = [None, None]
        self.legacy = None
        self.active_slot = -1
        self.active_generation = 0
        self.created = [False, False]
        self.fresh = False
        self.fail_write = None
        self.fail_fsync = None
        self.corrupt = set()
        self.migration_calls = 0
        self.legacy_truncated = False

    def ensure_layout(self):
        created_mask = 0
        for i in range(2):
            if not self.created[i]:
                self.created[i] = True
                if self.slots[i] is None:
                    # Sparse placeholder: logical size capacity, all zeros.
                    self.slots[i] = bytes(CAPACITY)
                    created_mask |= 1 << i
                elif len(self.slots[i]) == 0:
                    self.slots[i] = bytes(CAPACITY)
                    created_mask |= 1 << i
        if created_mask == 3:
            self.fresh = True
        return created_mask

    def make_record(self, generation, profiles):
        payload = b"".join(profiles)
        assert len(payload) <= MAX_PROFILES * PROFILE_SIZE
        assert len(payload) % PROFILE_SIZE == 0
        digest = slot_checksum(payload, generation)
        header = HEADER.pack(MAGIC, VERSION, generation, len(payload),
                             PROFILE_SIZE, digest)
        return (header + payload).ljust(CAPACITY, b"\0")

    def validate(self, idx):
        raw = self.slots[idx]
        if raw is None or len(raw) != CAPACITY:
            return None, -117
        if raw[:HEADER.size] == b"\0" * HEADER.size:
            return None, -61  # ENODATA: pristine sparse placeholder
        magic, ver, gen, plen, psize, digest = HEADER.unpack_from(raw, 0)
        if magic != MAGIC or ver != VERSION or psize != PROFILE_SIZE:
            return None, -22
        if plen > MAX_PROFILES * PROFILE_SIZE or plen % PROFILE_SIZE:
            return None, -22
        if idx in self.corrupt:
            return None, -5
        payload = raw[HEADER.size:HEADER.size + plen]
        if fnv1a64(HEADER.pack(MAGIC, VERSION, gen, plen, psize, 0) +
                   payload) != digest:
            return None, -5
        return (gen, [payload[i:i + PROFILE_SIZE]
                      for i in range(0, plen, PROFILE_SIZE)]), 0

    def save(self, profiles, generation):
        if generation <= self.active_generation:
            return {"write": -22, "sync_attempted": False, "sync": 0,
                    "durable": False, "uncertain": False,
                    "slot": self.active_slot, "generation": generation}
        target = 1 if self.active_slot == 0 else 0
        record = self.make_record(generation, profiles)
        if self.fail_write == target:
            # Interrupted write: only a short prefix lands; old slot intact.
            self.slots[target] = record[:100]
            return {"write": -5, "sync_attempted": False, "sync": 0,
                    "durable": False, "uncertain": False,
                    "slot": target, "generation": generation}
        if len(self.slots[target] or b"") != CAPACITY:
            # Sparse truncate repairs short/zero target length, no zeroing.
            self.slots[target] = record
        else:
            self.slots[target] = record
        if self.fail_fsync == target:
            return {"write": 0, "sync_attempted": True, "sync": -5,
                    "durable": False, "uncertain": True,
                    "slot": target, "generation": generation}
        self.active_slot = target
        self.active_generation = generation
        self.fresh = False
        return {"write": 0, "sync_attempted": True, "sync": 0,
                "durable": True, "uncertain": False,
                "slot": target, "generation": generation}

    def _migrate_legacy(self):
        self.migration_calls += 1
        legacy_before = self.legacy
        try:
            version, profiles = parse_legacy(self.legacy)
        except LegacyError as exc:
            assert self.legacy == legacy_before
            return {"state": "MIGRATION_FAILED", "error": exc.code,
                    "profiles": [], "generation": 0, "slot": 2,
                    "migrated": False, "migration_error": exc.code}
        legacy_version = version
        r = self.save(profiles, 1)
        assert self.legacy == legacy_before, "migration must preserve legacy file"
        if r["write"] or not r["durable"]:
            code = r["sync"] if r["write"] == 0 else r["write"]
            return {"state": "MIGRATION_FAILED", "error": code,
                    "profiles": [], "generation": 0, "slot": 2,
                    "migrated": False, "migration_error": code,
                    "write": r["write"], "sync": r["sync"],
                    "uncertain": r["uncertain"]}
        target = self.active_slot
        rec, err = self.validate(target)
        if err:
            self.active_slot = -1
            self.active_generation = 0
            return {"state": "MIGRATION_FAILED", "error": err,
                    "profiles": [], "generation": 0, "slot": 2,
                    "migrated": False, "migration_error": err}
        gen, validated_profiles = rec
        return {"state": "MIGRATED", "profiles": validated_profiles,
                "generation": gen, "slot": target, "migrated": True,
                "legacy_version": legacy_version, "migration_error": 0}

    def load(self):
        created = self.ensure_layout()
        recs = [self.validate(i) for i in range(2)]
        valid = [(recs[i][0][0], i, recs[i][0][1])
                 for i in range(2) if recs[i][1] == 0]
        empty_mask = sum((1 << i) for i in range(2) if recs[i][1] == -61)
        if valid:
            valid.sort(key=lambda x: (-x[0], x[1]))
            gen, slot, profiles = valid[0]
            self.active_slot = slot
            self.active_generation = gen
            other_slot = 1 - slot
            other_empty = bool(empty_mask & (1 << other_slot))
            other_valid = len(valid) == 2
            recovered = (not other_valid) and (not other_empty)
            return {"state": "VALID" if (other_valid or other_empty) else "FALLBACK_OLD",
                    "profiles": profiles, "generation": gen, "slot": slot,
                    "both_invalid": False,
                    "recovered_older": recovered,
                    "same_gen_tie": len(valid) == 2 and
                                    valid[0][0] == valid[1][0],
                    "slots_created": bool(created),
                    "errors": [recs[0][1], recs[1][1]]}
        self.active_slot = -1
        self.active_generation = 0
        if self.legacy is not None:
            result = self._migrate_legacy()
            result["slots_created"] = bool(created)
            return result
        if self.fresh or empty_mask == 3:
            return {"state": "FRESH", "profiles": [], "generation": 0,
                    "slot": 2, "both_invalid": False,
                    "recovered_older": False,
                    "slots_created": bool(created),
                    "errors": [recs[0][1], recs[1][1]]}
        return {"state": "BOTH_INVALID", "profiles": [], "generation": 0,
                "slot": 2, "both_invalid": True,
                "recovered_older": False,
                "slots_created": bool(created),
                "errors": [recs[0][1], recs[1][1]]}


class CoreModel:
    """Mirrors generation/coalescing/quiesce/rollback core state machine."""
    def __init__(self, backend):
        self.backend = backend
        self.requested = 0
        self.persisted = 0
        self.profiles = []
        self.dirty = False
        self.quiescing = False
        self.loading = False
        self.uncertain = False
        self.retries = 0
        self.last_error = 0

    def load(self):
        assert not self.loading
        self.loading = True
        r = self.backend.load()
        self.loading = False
        if r.get("error") is not None:
            # Backend refused (e.g. legacy migration failed): never present
            # this as a normal fresh empty policy.
            self.profiles = []
            self.requested = 0
            self.persisted = 0
            self.dirty = False
            self.uncertain = True
            self.last_error = r["error"]
            return r
        self.profiles = list(r.get("profiles", []))
        self.requested = r["generation"]
        self.persisted = r["generation"]
        self.dirty = False
        self.uncertain = False
        self.last_error = 0
        return r

    def mutate(self, profile):
        if self.quiescing or self.loading:
            return False
        self.profiles.append(profile)
        self.requested += 1
        self.dirty = True
        return True

    def worker_once(self):
        if self.requested <= self.persisted or not self.dirty:
            return True
        snapshot = self.requested
        snapshot_profiles = list(self.profiles)
        r = self.backend.save(snapshot_profiles, snapshot)
        if r["uncertain"]:
            self.uncertain = True
        if r["write"] == 0 and r["durable"]:
            self.persisted = snapshot
            self.last_error = 0
            self.uncertain = False
            self.dirty = self.requested > self.persisted
            return True
        self.retries += 1
        self.last_error = (r["sync"] if r["write"] == 0 else r["write"])
        assert self.persisted < snapshot
        return False

    def quiesce(self, attempts=1):
        self.quiescing = True
        if self.uncertain:
            self.quiescing = False
            return False
        for _ in range(attempts):
            if self.worker_once() and not self.dirty:
                return True
        return False

    def resume(self):
        self.quiescing = False
        return self.dirty


class SparseSlotFS:
    """Small model for sparse placeholder creation and strict validation."""
    def __init__(self):
        self.files = {}
        self.fsync_calls = 0
        self.active_slot = -1
        self.active_generation = 0

    def ensure_layout(self):
        created_mask = 0
        for name in ("slot_a", "slot_b"):
            if name not in self.files:
                # O_CREAT then vfs_truncate to fixed logical length: sparse.
                self.files[name] = {"size": CAPACITY, "data": b"",
                                    "physical_bytes": 0}
                created_mask |= (1 if name == "slot_a" else 2)
            elif self.files[name]["size"] == 0:
                self.files[name]["size"] = CAPACITY
                created_mask |= (1 if name == "slot_a" else 2)
        return created_mask

    def validate(self, name):
        f = self.files.get(name)
        if not f or f["size"] != CAPACITY:
            return None, -117
        header = f["data"][:HEADER.size].ljust(HEADER.size, b"\0")
        magic, ver, gen, plen, psize, digest = HEADER.unpack(header)
        if magic != MAGIC or ver != VERSION or psize != PROFILE_SIZE:
            return None, -22
        if plen > MAX_PROFILES * PROFILE_SIZE or plen % PROFILE_SIZE:
            return None, -22
        payload = f["data"][HEADER.size:HEADER.size + plen].ljust(plen, b"\0")
        if fnv1a64(HEADER.pack(MAGIC, VERSION, gen, plen, psize, 0) +
                   payload) != digest:
            return None, -5
        return (gen, payload), 0

    def save(self, name, generation, profiles):
        f = self.files[name]
        if f["size"] > CAPACITY:
            return -117
        payload = b"".join(profiles)
        digest = slot_checksum(payload, generation)
        data = HEADER.pack(MAGIC, VERSION, generation, len(payload),
                           PROFILE_SIZE, digest) + payload
        # Overwriting fixed-capacity slot changes no length; if short/zero,
        # truncate to fixed logical length with sparse tail.
        if f["size"] != CAPACITY:
            f["size"] = CAPACITY
        f["data"] = data
        f["physical_bytes"] = len(data)
        # fsync is still mandatory for real persistence; sparse tail writes 0.
        self.fsync_calls += 1
        return 0


def test_initialization_sparse():
    fs = SparseSlotFS()
    mask = fs.ensure_layout()
    assert mask == 3 and fs.fsync_calls == 0
    for name in ("slot_a", "slot_b"):
        assert fs.files[name]["size"] == CAPACITY
        assert fs.files[name]["physical_bytes"] == 0
        assert fs.validate(name)[1] != 0, "placeholder must not validate"
    # Existing slot must not be rewritten/truncated by later ensure.
    fs.files["slot_a"] = {"size": CAPACITY, "data": b"existing-marker",
                          "physical_bytes": 15}
    assert fs.ensure_layout() == 0
    assert fs.files["slot_a"]["data"] == b"existing-marker"
    # Zero-length file gets fixed logical length sparse placeholder.
    fs.files["slot_b"] = {"size": 0, "data": b"", "physical_bytes": 0}
    assert fs.ensure_layout() == 2
    assert fs.files["slot_b"]["size"] == CAPACITY
    assert fs.files["slot_b"]["physical_bytes"] == 0
    # Short non-zero file stays corrupt, never silently cleared or accepted.
    fs.files["slot_b"] = {"size": 128, "data": b"\x11" * 128,
                          "physical_bytes": 128}
    assert fs.ensure_layout() == 0
    assert fs.files["slot_b"]["size"] == 128
    assert fs.validate("slot_a")[1] != 0 and fs.validate("slot_b")[1] != 0
    # Partial initialization then save repairs target via truncate, one fsync.
    fs.files["slot_a"] = {"size": CAPACITY, "data": b"", "physical_bytes": 0}
    fs.files["slot_b"] = {"size": 0, "data": b"", "physical_bytes": 0}
    fs.ensure_layout()
    assert fs.files["slot_b"]["size"] == CAPACITY
    fsync_before = fs.fsync_calls
    assert fs.save("slot_a", 1, [make_profile(uid=10001)]) == 0
    assert fs.fsync_calls == fsync_before + 1
    rec, err = fs.validate("slot_a")
    assert err == 0 and rec[0] == 1
    # Restart recovery from persisted slot.
    fs2 = SparseSlotFS()
    fs2.files = {k: dict(v) for k, v in fs.files.items()}
    assert fs2.validate("slot_a")[0][0] == 1
    assert fs2.validate("slot_b")[1] != 0


def test_legacy_migration_model():
    # 1. fresh layout absent + valid v4 legacy -> migrated, old file untouched.
    p1 = make_profile(4, b"com.old.a", 10001)
    legacy = struct.pack("<II", LEGACY_MAGIC, 4) + p1
    b = DualSlotBackend(); b.legacy = legacy
    c = CoreModel(b); r = c.load()
    assert r["state"] == "MIGRATED" and r["generation"] == 1
    assert r["slot"] == 0 and r["migrated"]
    assert len(c.profiles) == 1 and c.requested == c.persisted == 1
    assert b.legacy == legacy and not b.legacy_truncated
    assert b.slots[1] != bytes(CAPACITY) or b.validate(1)[1] != 0

    # 2. second start sees valid new slot; must not migrate again.
    b2 = DualSlotBackend(); b2.created = [True, True]
    b2.slots = list(b.slots); b2.legacy = legacy
    calls_before = b2.migration_calls
    r2 = CoreModel(b2).load()
    assert r2["state"] == "VALID" and b2.migration_calls == calls_before
    assert b2.legacy == legacy

    # 3. new layout valid (two slots) + legacy valid: use new, never override.
    b3 = DualSlotBackend(); b3.created = [True, True]
    b3.slots[0] = b3.make_record(5, [make_profile(4, b"new.a", 20001)])
    b3.slots[1] = b3.make_record(6, [make_profile(4, b"new.b", 20002)])
    b3.legacy = legacy
    r3 = CoreModel(b3).load()
    assert r3["state"] == "VALID" and r3["generation"] == 6
    assert r3["profiles"][0][4:21].startswith(b"new.b")
    assert b3.migration_calls == 0 and b3.legacy == legacy

    # 4. one valid + one invalid new slot: still prefer valid new layout.
    b4 = DualSlotBackend(); b4.created = [True, True]
    b4.slots[0] = b4.make_record(5, [make_profile(4, b"new.a", 20001)])
    b4.slots[1] = b"short-corrupt"
    b4.legacy = legacy
    r4 = CoreModel(b4).load()
    assert r4["state"] == "FALLBACK_OLD" and r4["generation"] == 5
    assert b4.migration_calls == 0

    # 5. new slots damaged but legacy valid -> recover by migration.
    b5 = DualSlotBackend(); b5.created = [True, True]
    b5.slots = [b"garbage", b"garbage"]; b5.legacy = legacy
    r5 = CoreModel(b5).load()
    assert r5["state"] == "MIGRATED" and r5["generation"] == 1
    assert b5.legacy == legacy

    # 6. neither new layout data nor legacy exists -> normal FRESH.
    b6 = DualSlotBackend()
    r6 = CoreModel(b6).load()
    assert r6["state"] == "FRESH" and r6["profiles"] == []

    # 7. legacy v2/v3 conversion (776-byte struct, old domain/flags migration).
    p_v2 = make_profile(2, b"com.v2", 30001, allow_su=True,
                        domain=b"u:r:su:s0")
    assert len(p_v2) == 776
    legacy_v2 = struct.pack("<II", LEGACY_MAGIC, 2) + p_v2
    b7 = DualSlotBackend(); b7.legacy = legacy_v2
    r7 = CoreModel(b7).load()
    assert r7["state"] == "MIGRATED" and len(r7["profiles"]) == 1
    migrated = r7["profiles"][0]
    assert struct.unpack_from("<I", migrated, 0)[0] == 4
    assert migrated[704:715] == b"u:r:ksu:s0\0"
    assert struct.unpack_from("<Q", migrated, 776)[0] == 1

    # 8. corrupt/unsupported legacy: preserve old file, fail migration closed.
    for bad in (
        b"short",
        struct.pack("<II", 0x12345678, 4),
        struct.pack("<II", LEGACY_MAGIC, 1) + b"x" * 784,
        struct.pack("<II", LEGACY_MAGIC, 4) + p1[:-1],
        struct.pack("<II", LEGACY_MAGIC, 4) + p1 + b"x" * 10,
        struct.pack("<II", LEGACY_MAGIC, 4) +
        make_profile(3, b"bad.version", 50001),
    ):
        b8 = DualSlotBackend(); b8.legacy = bad
        c8 = CoreModel(b8); r8 = c8.load()
        assert r8["state"] == "MIGRATION_FAILED", (r8, bad[:16])
        assert r8["error"] is not None and b8.legacy == bad
        assert c8.uncertain and c8.persisted == 0 and c8.profiles == []
        assert not c8.quiesce(), "migration failure must fail closed"

    # 9. migration write failure: old intact, failure not empty; retry works.
    b9 = DualSlotBackend(); b9.legacy = legacy; b9.fail_write = 0
    c9 = CoreModel(b9); r9 = c9.load()
    assert r9["state"] == "MIGRATION_FAILED" and r9["write"] == -5
    assert b9.legacy == legacy and b9.active_slot == -1
    assert c9.uncertain and not c9.quiesce()
    b9.fail_write = None
    # restart-equivalent load retries migration and succeeds
    b9.slots[0] = b9.slots[0]  # partial remains invalid
    c9b = CoreModel(b9); r9b = c9b.load()
    assert r9b["state"] == "MIGRATED" and r9b["generation"] == 1
    assert b9.legacy == legacy

    # 10. migration fsync failure: not durable -> migration failed, old intact.
    b10 = DualSlotBackend(); b10.legacy = legacy; b10.fail_fsync = 0
    c10 = CoreModel(b10); r10 = c10.load()
    assert r10["state"] == "MIGRATION_FAILED" and r10["sync"] == -5
    assert b10.legacy == legacy and b10.active_slot == -1
    assert c10.uncertain and c10.persisted == 0
    # If the write was lost on reboot, migration retries from legacy.
    b10.slots[0] = None; b10.created[0] = False; b10.fail_fsync = None
    r10b = CoreModel(b10).load()
    assert r10b["state"] == "MIGRATED" and b10.legacy == legacy

    # 11. race: writer/mutation rejected during load/migration; worker no-op.
    b11 = DualSlotBackend(); b11.legacy = legacy
    c11 = CoreModel(b11)
    c11.loading = True
    assert not c11.mutate(make_profile(4, b"during", 40001))
    assert c11.worker_once() and c11.requested == 0 and c11.persisted == 0
    c11.loading = False
    r11 = c11.load()
    assert r11["state"] == "MIGRATED" and c11.requested == c11.persisted == 1
    assert c11.worker_once() and not c11.dirty


def sim_tests():
    # 1. fresh layout, first save slot 0, second slot 1, generation selection.
    b = DualSlotBackend(); c = CoreModel(b)
    r = c.load(); assert r["state"] == "FRESH" and r["generation"] == 0
    assert c.mutate(make_profile(uid=1)); assert c.worker_once()
    assert c.persisted == 1 and b.active_slot == 0
    assert c.mutate(make_profile(uid=2)); assert c.worker_once()
    assert c.persisted == 2 and b.active_slot == 1
    b2 = DualSlotBackend(); b2.slots = [b.slots[0], b.slots[1]]
    b2.created = [True, True]
    r = b2.load(); assert r["generation"] == 2 and r["slot"] == 1
    assert r["state"] == "VALID"

    # 2. interrupted new-slot write recovers old slot explicitly.
    b = DualSlotBackend(); c = CoreModel(b); c.load()
    assert c.mutate(make_profile(uid=1)) and c.worker_once()
    old = b.slots[0]
    assert c.mutate(make_profile(uid=2)); b.fail_write = 1
    assert not c.worker_once(); assert c.persisted == 1 and b.active_slot == 0
    b2 = DualSlotBackend(); b2.created = [True, True]
    b2.slots = [b.slots[0], b.slots[1]]
    r = b2.load(); assert r["state"] == "FALLBACK_OLD" and r["generation"] == 1
    assert r["recovered_older"] is True and b2.slots[0] == old

    # 3. checksum corruption rejected; old valid slot selected + flagged.
    b = DualSlotBackend(); c = CoreModel(b); c.load()
    c.mutate(make_profile(uid=1)); c.worker_once()
    c.mutate(make_profile(uid=2)); c.worker_once()
    b2 = DualSlotBackend(); b2.created = [True, True]; b2.slots = list(b.slots)
    b2.corrupt.add(1)
    r = b2.load(); assert r["generation"] == 1 and r["slot"] == 0
    assert r["state"] == "FALLBACK_OLD" and r["recovered_older"] is True

    # 4. same generation tie picks slot 0.
    b = DualSlotBackend(); b.created = [True, True]
    b.slots[0] = b.make_record(7, [make_profile(uid=1)])
    b.slots[1] = b.make_record(7, [make_profile(uid=2)])
    r = b.load(); assert r["generation"] == 7 and r["slot"] == 0
    assert r["same_gen_tie"]

    # 5. backend refuses generation rollback.
    b = DualSlotBackend(); c = CoreModel(b); c.load()
    c.mutate(make_profile(uid=1)); c.worker_once()
    c.mutate(make_profile(uid=2)); c.worker_once()
    r = b.save([make_profile(uid=3)], 1)
    assert r["write"] == -22 and not r["durable"]
    assert b.active_generation == 2

    # 6. coalescing and repeated updates.
    b = DualSlotBackend(); c = CoreModel(b); c.load()
    c.mutate(make_profile(uid=1)); c.mutate(make_profile(uid=2))
    assert c.requested == 2 and c.worker_once() and c.persisted == 2
    c.mutate(make_profile(uid=3)); c.mutate(make_profile(uid=4))
    snap = c.requested
    b.save(list(c.profiles), snap)
    c.persisted = snap; c.requested += 1
    c.dirty = c.requested > c.persisted
    assert c.worker_once() and c.persisted == c.requested

    # 7. write failure retry never advances persisted generation.
    b = DualSlotBackend(); c = CoreModel(b); c.load()
    c.mutate(make_profile(uid=1)); b.fail_write = 0
    assert not c.worker_once(); assert c.persisted == 0 and c.dirty
    assert c.retries == 1
    b.fail_write = None
    assert c.worker_once() and c.persisted == 1

    # 8. fsync failure separated from generation persistence.
    b = DualSlotBackend(); c = CoreModel(b); c.load()
    c.mutate(make_profile(uid=1)); b.fail_fsync = 0
    assert not c.worker_once(); assert c.persisted == 0 and c.uncertain
    b.fail_fsync = None
    assert c.worker_once() and c.persisted == 1
    assert b.active_generation == 1

    # 9. quiesce waits latest generation; rollback/resume retries.
    b = DualSlotBackend(); c = CoreModel(b); c.load()
    c.mutate(make_profile(uid=1)); b.fail_write = 0
    assert not c.quiesce(attempts=1)
    assert c.quiescing and c.persisted == 0 and c.dirty
    assert not c.mutate(make_profile(uid=2))
    c.resume(); b.fail_write = None
    assert c.worker_once() and c.persisted == 1
    assert c.quiesce(attempts=1) and c.persisted == c.requested == 1

    # 10. both invalid safely empty and never claims old generation.
    b = DualSlotBackend(); b.created = [True, True]
    b.slots = [b"garbage", b"garbage"]
    r = b.load()
    assert r["state"] == "BOTH_INVALID" and r["profiles"] == []
    assert r["generation"] == 0 and r["both_invalid"] and r["slot"] == 2
    c = CoreModel(b); c.load(); assert c.persisted == 0 and c.requested == 0
    c.mutate(make_profile(uid=1)); assert c.worker_once()
    assert c.persisted == 1 and b.active_slot == 0

    # 11. fixed-capacity record layout and checksum coverage.
    b = DualSlotBackend(); b.created = [True, True]
    p = make_profile(uid=9)
    rec = b.make_record(3, [p])
    assert len(rec) == CAPACITY
    magic, ver, gen, plen, psize, digest = HEADER.unpack_from(rec, 0)
    assert (magic, ver, gen, plen, psize) == (MAGIC, VERSION, 3,
                                              PROFILE_SIZE, PROFILE_SIZE)
    assert fnv1a64(HEADER.pack(MAGIC, VERSION, gen, plen, psize, 0) + p) == digest
    print("dual-slot format, migration and persistence simulation: PASS")


if __name__ == "__main__":
    static_checks()
    test_fnv_vectors()
    test_initialization_sparse()
    test_legacy_migration_model()
    sim_tests()
    print("NOTE: host models only; kernel build/F2FS behavior requires CI/device")
