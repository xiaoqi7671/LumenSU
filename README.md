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

## Download

- [Latest release (APK)](https://github.com/xiaoqi7671/LumenSU/releases/latest)
- [All releases](https://github.com/xiaoqi7671/LumenSU/releases)
## Development and verification

- Offline CFI compatibility check, packed DDK metadata and ksud/manager signature verification: [docs/cfi-offline-check.md](docs/cfi-offline-check.md)
