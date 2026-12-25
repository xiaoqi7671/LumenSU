# CI prebuilt embedded assets

`builtin-assets-aarch64-v2.7.0.tar.gz` 是 `userspace/ksud/bin/aarch64/` 在本地按构建指南编好的非跟踪资源，供 GitHub-hosted runner 直接恢复 BuiltZygisk / ksuinit：

- BuiltZygisk v2.7.0（commit `71b2320`，NyaZygisk `v2.7.0 (464-71b2320-release)`）
- 旧的 9 个 `*_kernelsu.ko`（仅作占位，CI 会用当前 `versionCode` 重建并覆盖 android12-5.10 到 android17-6.18-kg5/kg6）
- 当前源码编出的 `ksuinit`

包内路径为 `aarch64/<files>`。上游内核/内置 Zygisk 更新后，需要重新生成并替换此包；LKM 已由 `build.yml` 的 `build-lkm` 任务按当前源码重建。
