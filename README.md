> [!WARNING]
> **SELinux 隐藏说明 / SELinux hiding notice:** LumenSU 当前的 SELinux 隐藏为自行实现，基于 [`wqhlgr/ksu-selinux-filter`](https://github.com/wqhlgr/ksu-selinux-filter) 的思路在 `kernelsu.ko` 内重新实现，并非上游官方功能，可能存在兼容性问题。如果在不同内核版本、ROM 或系统环境上遇到兼容性问题，请直接在本仓库提交 issue：<https://github.com/xiaoqi7671/LumenSU/issues>
>
> The current SELinux hiding in LumenSU is LumenSU's own in-kernel reimplementation inspired by [`wqhlgr/ksu-selinux-filter`](https://github.com/wqhlgr/ksu-selinux-filter), not an official upstream feature. Compatibility issues may exist. If you run into one on a specific kernel version, ROM, or system environment, please open an issue in this repository: <https://github.com/xiaoqi7671/LumenSU/issues>

<div align="center">
  <h1>LumenSU</h1>
  <p>Independent fork of <a href="https://github.com/SukiSU-Nova/SukiSU-Nova">SukiSU-Nova</a> focused on fixing small overlooked issues and shipping fixes faster.</p>
  <p>
    <a href="https://github.com/xiaoqi7671/LumenSU/releases/latest"><img src="https://img.shields.io/github/v/release/xiaoqi7671/LumenSU?label=Release&logo=github" alt="Latest Release"></a>
    <img src="https://img.shields.io/badge/License-GPL--3.0--only-555" alt="GPL-3.0-only">
    <img src="https://img.shields.io/badge/AI--assisted-Doubao%20Work-6B5CE7" alt="AI-assisted">
    <img src="https://img.shields.io/badge/Model-DeepSeek%204.1%201214-4D6BFE" alt="DeepSeek 4.1 1214">
  </p>
</div>

> [!NOTE]
> **AI 声明 / AI assistance notice:** 本仓库的部分改动由豆包工作（Doubao Work）中的 **DeepSeek 4.1 1214** 模型辅助完成；所有改动均经维护者审核后提交。

LumenSU is a community fork of SukiSU-Nova. It keeps the original project's GPL-3.0-only license and upstream attribution while maintaining its own fixes, build flow, app identity and release cadence.

## Overview

LumenSU provides kernel-based root management for Android together with the LumenSU Manager app, a kernel module (LKM) distribution flow, and an offline CFI compatibility checker. The project does not replace the upstream project's full feature set with a separate design; it carries the manager and kernel features forward while fixing issues specific to this fork's supported kernels and build pipeline.

The current v4.0.0 line focuses on:

- **CFI-safe kernel callbacks**: the runtime permanent gate has been removed. Kernel callbacks (task_work, syscall table hooks, mount hiding, ksud integration, file wrapper, kprobe/kretprobe and sys_enter tracepoints) are statically compiled C functions, with runtime-resolved kernel calls isolated behind narrow `__nocfi` raw helpers instead of executing generated code pages.
- **Offline CFI compatibility checks**: shipped resources cover all nine release KMIs, including legacy shadow CFI and KCFI kernels. The checker validates indirect-call checks, raw-leaf whitelists, jump tables, data relocation targets and runtime-resolved targets, and fails closed with `PASS` / `FAIL` / `INCOMPLETE` / `ERROR` states.
- **SELinux hiding**: the self-implemented in-kernel SELinux hiding feature described in the notice above, with its own configuration and active-state handling in the manager.
- **LumenSU Manager reliability**: hardened distributed theme-upload fallback so a rejected or slow mirror falls back to another ingress without invalidating the account session, plus updated settings and SELinux-hiding state handling.
- **Reproducible, compatible APK packaging**: ksud is built for ARM64 and embedded into the manager; the manager identity is randomized per build; the release APK is split by ABI, signed v2-only, and checked against the kernel/ksud certificate parser before upload.

## Features

The manager and kernel include the upstream-derived feature set maintained by this fork, including:

- Kernel-based `su` and root permission management, app profiles, module management and KPM support.
- Built-in Zygisk (NyaZygisk) status and controls.
- Kernel extension controls such as CPU/vvar spoofing, version spoofing, AVC log spoofing, SELinux hiding, mount view hiding and SUSFS controls.
- Theme Store browsing, download, upload and multi-source mirrors.
- Miuix and Material 3 Expressive interfaces, including Miuix splash and module/sorting options.
- Manager APK architecture: `arm64-v8a` only for the current release scope (`x86_64`, `riscv64` and ARM32 are temporarily not built).

For the detailed kernel-side documentation (including the SELinux hiding notice), see [`docs/README.md`](docs/README.md) and [`docs/zh/README.md`](docs/zh/README.md).

## Compatibility

- Release LKM builds target the nine DDK KMIs below; each release APK embeds or bundles the matching modules and KPM resources:
  `android12-5.10`, `android13-5.10`, `android13-5.15`, `android14-5.15`, `android14-6.1`, `android15-6.6`, `android16-6.12`, `android17-6.18-kg5` and `android17-6.18-kg6`.
- GKI 2.0 devices (kernel 5.10+) are the primary LKM target. Older or non-GKI kernels require manual kernel integration and the appropriate kernel configuration; they are not covered by the prebuilt LKM matrix.
- Current official release architecture: **ARM64 (`arm64-v8a`) only**. The manager APK and embedded ksud must match the flashed LKM/ksud `versionCode`.
- **Temporarily unsupported / not built:** `x86_64`, `riscv64` and ARM32 (`armeabi-v7a`). Their source and architecture definitions are intentionally retained; re-enabling them requires completing the corresponding architecture source adaptation and CI validation. This is a temporary build-scope restriction, not a permanent removal or abandonment.
- CFI checking is a compatibility gate for the supported build matrix, not a guarantee that every ROM, kernel backport or third-party module combination is bug-free. If you use a non-standard kernel, test it yourself and report the exact KMI/ROM details.

## Download

- [Latest release (APK)](https://github.com/xiaoqi7671/LumenSU/releases/latest)
- [All releases](https://github.com/xiaoqi7671/LumenSU/releases)

Official release assets contain one single-ABI ARM64 manager APK (`arm64-v8a`) and the corresponding standalone `ksud-aarch64-linux-android` binary. Official APKs are v2-only signed because the kernel certificate check only accepts the v2 signing block.

## Build and CI

All builds are produced by GitHub-hosted Actions runners; the repository workflow does not require a local Manager build. The CI has two separate entry workflows that share the same preparation and packaging implementation:

### Test build (`test-build.yml`)

- Trigger: manual `workflow_dispatch` (optionally selecting a `source_ref` tag, branch or commit).
- Calls the shared `build.yml` with `build_kind: test`, which runs Manager unit tests and builds all nine KMI LKMs. The CFI check job is skipped only for this test entry so a test APK can still be produced while CFI issues are being investigated; LKM, ksud or Manager compilation/test failures still fail the workflow.
- Does not use the `release-signing` environment or any release signing secrets. It generates an ephemeral test signing key per run, builds matching test LKM modules with that test certificate identity, signs the ARM64 APK v2-only with the test key, and verifies the complete bundle.
- Artifacts are named `LumenSU-test-<run_number>`, APK files use the `-test.apk` suffix, and `BUILD_INFO.txt` marks `TEST_BUILD=true`. Test builds never create a GitHub Release and must not be treated as release artifacts.

### Formal release build (`release.yml`)

- Trigger: push of a formal version tag matching `v*` (for example `v4.0.0`), or manual `workflow_dispatch` on `main` or a formal version tag. It accepts no inputs that can disable or weaken the CFI gate.
- Trusted refs only: the workflow rejects refs other than `main` or `refs/tags/vX.Y.Z`, and the `release-signing` GitHub Environment is additionally restricted by deployment rules to `main` and `v*` tags, with release tags protected by a repository ruleset. Automatic main pushes do not produce a formal signed build, so creating a release tag does not rebuild a commit that already has a formal artifact.
- Calls the shared `build.yml` with `build_kind: release`, which runs:
  - the 9-KMI `build-lkm` matrix in parallel; and
  - the 9-KMI `cfi-check` matrix in parallel, with `tools/test_cfi_check.py`, `tools/verify_cfi_data.py` and a required JSON `status == "PASS"` result for every KMI;
  - Manager unit tests (`:app:testDebugUnitTest`).
- The single `package-release` job requires the shared preparation workflow to succeed (all 9 LKM builds, all 9 CFI checks and Manager unit tests). It downloads the nine already-built LKM modules, builds ksud once, builds the manager release APK once for ARM64, signs it v2-only, and verifies package identity, version, certificate/signature interoperability, embedded ksud, bundled LKM modules and KPM resources with `tools/verify_bundle.py`.
- Only this `package-release` job uses the `release-signing` GitHub Environment and its signing secrets; the workflow-level ref guard and the Environment deployment rules both reject untrusted refs before signing credentials are available. Artifacts are uploaded as `LumenSU-release-<run_number>` for a separate explicit GitHub Release publication step.

### Shared build details

- `build.yml` is reusable preparation logic; `.github/actions/package-lumen/action.yml` is the single shared packaging implementation used by both entries.
- Version codes are calculated from the fork's shallow-history boundary, so the LKM, ksud and manager APK share one `versionCode`.
- Release LKM builds use the dockerized prebuilt DDK images for the nine supported KMIs; the embedded aarch64 assets package supplies BuiltZygisk and `ksuinit`.
- Manager packaging randomizes internal library and component identity per build, verifies the embedded ksud against the standalone `ksud-*` files, checks KPM assets and `libkptools.so`, and verifies the v2-only certificate against the kernel/ksud parsers.
- Pull requests run `.github/workflows/pr-check.yml` for syntax/static checks, LKM builds, CFI checks and unsigned manager compilation without release signing secrets.

## Development and verification

- Offline CFI compatibility check, packed DDK metadata and ksud/manager signature verification: [docs/cfi-offline-check.md](docs/cfi-offline-check.md)
- Offline checker unit tests: `python3 tools/test_cfi_check.py -v` (requires `pyelftools` and `capstone`).
- Resource integrity check: `python3 tools/verify_cfi_data.py`.
- Manager bundle verification helper: `tools/verify_bundle.py`.

## License and acknowledgements

LumenSU is licensed under GPL-3.0-only, except for files that retain their upstream licenses (for example kernel files under GPL-2.0-only). Upstream attribution and acknowledgements remain with SukiSU-Nova and its upstream projects; see the repository's `LICENSE` and existing source headers for details.
