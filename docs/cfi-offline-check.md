# 离线 CFI 可用性检查与 ksud/管理器互认

这份文档记录 LumenSU 为什么需要离线 CFI 检查、检查器如何使用、资源如何重建，以及 CI
中已经固化的防回归流程。

## 1. 背景：永久 Gate 与 GKI CFI 不兼容

2026-12 合并后的模块在真机“一加载就崩溃”，且 pstore/dmesg 后半段被截断。离线分析完整版
DDK 的 `vmlinux` 和各 KMI 的 `kernelsu.ko` 后确认不是业务逻辑问题，而是永久 Gate 与 CFI
严格模式冲突：

- 9 个实际发布 KMI 全部开启了严格 CFI（`CONFIG_CFI_PERMISSIVE=n`），并带有
  `CONFIG_ARM64_BTI=y`、`CONFIG_ARM64_PTR_AUTH=y`：

  | KMI | CFI 模式 | 关键配置 |
  |---|---|---|
  | android12-5.10 | legacy shadow CFI | `CONFIG_CFI_CLANG=y`, `CONFIG_CFI_CLANG_SHADOW=y` |
  | android13-5.10 | legacy shadow CFI | 同上 |
  | android13-5.15 | legacy shadow CFI | 同上 |
  | android14-5.15 | legacy shadow CFI | 同上 |
  | android14-6.1 | KCFI | `CONFIG_CFI_CLANG=y`（无 shadow） |
  | android15-6.6 | KCFI | 同上 |
  | android16-6.12 | KCFI | 同上 |
  | android17-6.18-kg5 | KCFI | `CONFIG_CFI=y`, `CONFIG_CFI_ICALL_NORMALIZE_INTEGERS=y` |
  | android17-6.18-kg6 | KCFI | 同上；与 kg5 是不同代次，分别保存资源 |

- **旧版（legacy）CFI（5.10/5.15）**：内核通过 `__cfi_slowpath* -> __cfi_check(typeid, target)`
  校验间接调用目标，只认可 CFI shadow 中模块 `core_layout` 页、`is_kernel_text` 或
  `__module_address` 能解析到的目标。永久 Gate 是 `module_alloc()` 分配的裸页，不在任何
  CFI 成员集合里；内核从 kretprobe/sys_call_table/tracepoint/fops 等 CFI 间接调用点进入 Gate
  时会直接走 `handle_cfi_failure()` -> `panic("CFI failure ...")`。
  另外 `ksu_permanent_gate_validate_orig()` 用 kallsyms 拿到
  `is_module_text_address` 的裸地址后直接 `blr x20`，而该函数自身不是 `__nocfi`，反汇编确认
  0x774c 附近存在对 `__cfi_slowpath` 的调用；用完整版 DDK 的 `__cfi_check` 模拟执行也返回
  失败（typeid `0x1c18dd835dce7a3b`）。
- **KCFI（6.1+）**：每个受检函数入口前 4 字节是 KCFI 类型哈希，间接调用点检查
  `target - 4` 处哈希是否匹配，不匹配会执行 `brk #0x8228`。`module_alloc()` 的裸 Gate 页
  没有这个前缀，必然失败。
- 结论：现有永久 Gate 方案在全部 9 个 KMI 上都不可用，必须先按 CFI 规则重新设计回调方式，
  不能靠加日志或“只写回滚标记”绕过。检查器会明确拦住这些构建产物。

## 2. 仓库中的离线资源

完整 DDK 镜像包含 `vmlinux`（每份几百 MB，9 份合计远超 GitHub 单文件/仓库友好体积），
因此仓库只提交从完整 DDK 提取的紧凑 CFI 资源，位于 `tools/cfi-data/`，总计约 11 MB：

```
tools/cfi-data/
├── manifest.json                 # 9 个 KMI 的来源镜像、模式、校验和
├── android12-5.10/
│   ├── meta.json                 # CFI 模式、严格模式、符号地址、校验和
│   ├── symbols.xz                # System.map + KCFI target-4 类型哈希
│   ├── cfi_check.xz              # legacy CFI __cfi_check 机器码（模拟执行用）
│   └── config.xz                 # 原始 .config 快照
└── ...（其余 8 个 KMI 同样结构）
```

- `legacy` 资源包含完整 `__cfi_check` 机器码与地址，可按真实内核的决策树模拟
  `__cfi_check(typeid, target)`，不靠猜测。
- `kcfi` 资源包含从 `vmlinux` 每个文本符号 `addr-4` 读出的 4 字节 KCFI 类型哈希，并保留
  `System.map` 的地址与类型。
- 每个资源的 SHA-256 都写在 `meta.json`，`tools/verify_cfi_data.py` 会全量校验。
- 完整 DDK 来源：`ghcr.io/ylarod/ddk:<KMI>-<日期>` 完整镜像 / `Ylarod/ddk-prebuilts` 的
  `kdir` LFS 归档（`ddk-min` 不含 `vmlinux`，不能满足离线检查需要）。9 个目标分别使用：

  | KMI | 完整 DDK 镜像 |
  |---|---|
  | android12-5.10 | `ghcr.io/ylarod/ddk:android12-5.10-20260828` |
  | android13-5.10 | `ghcr.io/ylarod/ddk:android13-5.10-20260828` |
  | android13-5.15 | `ghcr.io/ylarod/ddk:android13-5.15-20260828` |
  | android14-5.15 | `ghcr.io/ylarod/ddk:android14-5.15-20260828` |
  | android14-6.1 | `ghcr.io/ylarod/ddk:android14-6.1-20260828` |
  | android15-6.6 | `ghcr.io/ylarod/ddk:android15-6.6-20260828` |
  | android16-6.12 | `ghcr.io/ylarod/ddk:android16-6.12-20260828` |
  | android17-6.18-kg5 | `ghcr.io/ylarod/ddk:android17-6.18-kg5-20261202` |
  | android17-6.18-kg6 | `ghcr.io/ylarod/ddk:android17-6.18-kg6-20261202` |

  `android17-6.18` 的 kg5/kg6 不能共用一份 CFI 数据。

## 3. 本地使用方法

```bash
# 1) 校验仓库内资源完整性
python3 tools/verify_cfi_data.py

# 2) 检查单个 KMI 的 kernelsu.ko（需要 pyelftools + capstone）
python3 -m pip install pyelftools capstone
python3 tools/cfi_check.py \
  --kmi android12-5.10 \
  --ko lkm-assets/android12-5.10_kernelsu.ko

# 3) 生成机器可读结果
python3 tools/cfi_check.py --kmi android16-6.12 \
  --ko lkm-assets/android16-6.12_kernelsu.ko \
  --json cfi-android16-6.12.json
```

结果分为四态，退出码与 JSON `status` 对应：

| 状态 | 含义 | 退出码 |
|---|---|---|
| `PASS` | 所有检查完成且全部通过，无 FAIL、无未决项 | 0 |
| `FAIL` | 已确定违反 CFI/编译约束（Gate、错误类型哈希、非 `.cfi_jt` 指针等） | 1 |
| `INCOMPLETE` | 有 WARN/未决项（运行时 load 目标、未解析哈希、未覆盖调用点、零调用点等），不能证明通过 | 3 |
| `ERROR` | 参数/资源缺失或校验失败、ELF/JSON 解析错误等工具自身不能完成 | 2 |

当前分支的 9 个旧模块都会返回 `FAIL`：5.10/5.15 同时报永久 Gate 与
`is_module_text_address` 裸 kallsyms 调用；6.1+ 报永久 Gate 缺少 KCFI 类型哈希；部分
KMI 还可能同时带有 `INCOMPLETE` 的未决调用点警告。这是符合事实的结果，重做 Gate 方案前
不应绕过，也不要把该检查改为仅警告。

检查器覆盖：

1. 模块插桩模式与 KMI 是否一致（legacy 必须有 `__cfi_slowpath*`，KCFI 必须有
   `__kcfi_typeid_*`）。
2. legacy：扫描每个 `__cfi_slowpath*` 调用点，回溯 `x1` 目标来源，并验证该
   `__cfi_slowpath*` 调用点确实与后续间接分支使用同一个目标寄存器（支持 callee-saved
   寄存器以及栈槽保存/恢复别名；栈槽要求 slowpath 前最近一次写入确实是目标值，且
   slowpath 后到读取前没有被其他值覆盖）；无法证明配对时保持 `INCOMPLETE`。对静态已知或
   kallsyms 解析出的目标，用仓库内 `__cfi_check` 机器码模拟校验；目标虽由结构体/全局
   指针动态取得但调用点已与 `__cfi_slowpath*` 配对时，记录
   `legacy_dynamic_target_protected` INFO，由内核 CFI 在运行时校验。同时检查数据重定位
   函数指针是否指向编译器生成的 `.cfi_jt` 跳板，而非裸函数入口/Gate 模板。
3. KCFI：扫描每个间接调用点，要求调用点具有完整且合法的 KCFI 检查前缀；提取调用点
   期望类型哈希，静态模块目标读取模块内 `target-4` 哈希对比，运行时
   `find_kernel_symbol_exact` 等解析出的内核符号用 `System.map` + `vmlinux` 类型哈希
   对比。已带有效 KCFI 前缀的动态加载目标记录 `kcfi_dynamic_target_protected` INFO，
   而不是误报未保护调用。Clang 局部 switch 跳转表（`adr`/`adrp+add`、索引加载、
   `add`、`br`）只有在能证明前置 `cmp #imm; b.hi` 支配最终 `br`、`b.hi` 跳到分发路径
   之后的函数内 default 块且 taken 路径不会经任何可解析控制流重新进入该 `br`、比较后索引
   寄存器未被覆盖、`cmp` 与索引位宽/扩展语义一致（`cmp wN` + 完整 `xN` 必须证明所有到达
   `cmp` 的路径上最近定义来自 32 位 `wN` 写入，函数调用仅在 callee-saved 寄存器上保留），
   且按加载宽度（`ldr w` 4 / `ldr x` 8 / `ldrsw` 有符号 4 等）和实际索引移位步长读取并检查
   全部表项都指向当前函数内部指令时才记录 `kcfi_local_jump_table` INFO；否则保持
   `INCOMPLETE`。加载结果按 AArch64 实际寄存器写入语义模拟（`ldrsb/ldrsh wN` 先符号扩展至
   32 位并清零 X 高 32 位，`ldrsb/ldrsh xN` 与 `ldrsw xN` 符号扩展至 64 位），ADD 第三操作数
   同时验证源寄存器宽度、`UXTW/SXTW/UXTX/SXTX` 扩展或普通 64 位移位、移位量（0–4）及最终
   目标计算；不支持或宽度不一致的组合同样拒绝识别。CFG 中落在函数范围内但未解码的后继地址、
   目标未知的其他间接分支都按无法证明拒绝识别。只有
   最小 raw leaf 可以通过 `RAW_LEAF_SPECS` 的精确白名单豁免：绑定精确符号、预期参数
   寄存器/必要重定位、尺寸上限，并要求函数体内恰好一个间接分支、无直接 `bl`；
   open/show 必须证明分支使用未被覆盖的入口 `orig`，syscall 必须证明目标来自
   `ksu_syscall_table` 的加载并沿用同一加载结果；白名单符号缺失或结构不符都报
   WARN/`INCOMPLETE`，不会静默放行。
4. 永久 Gate 策略检查：检测 `ksu_permanent_gate_*` / `gate_template_*` 符号，以及
   `module_alloc` / `set_memory_x` / `set_memory_ro` / `set_memory_rw` 等运行期分配或修改
   可执行页的导入符号/字符串，避免 Gate 改名后漏检无 CFI 元数据的裸可执行页。

限制（必须在评审时保留）：

- 通过 `file->f_op`、全局指针、结构体字段等在运行时取得的目标，若调用点没有可验证的
  legacy `__cfi_slowpath*` 配对或 KCFI 检查前缀，静态检查仍会报 WARN 并降为
  `INCOMPLETE`，不能凭目标来源看起来可信就 PASS；仍需源码审查和真机/后续验证。
- raw leaf 白名单只覆盖 `ksu_raw_call_orig_open`、`ksu_raw_call_orig_show`、
  `ksu_raw_call_orig_syscall`；业务函数不得整体加 `__nocfi`，也不得用前缀或通配符放行。
- 检查器验证的是 CFI 兼容性，不是模块全部业务逻辑正确性；通过不代表没有其他运行时问题。
- 资源来自对应 DDK 的预构建内核；如果发布 KMI 镜像或内核配置变化，必须重新生成对应
  `tools/cfi-data/<KMI>/`。

## 4. 重新生成资源

从完整 DDK 镜像或 `Ylarod/ddk-prebuilts` 获取对应 KMI 的 `kdir` 归档，解出其中的
`vmlinux`、`System.map`、`.config`（可选 `Module.symvers`/`vmlinux.symvers`），然后：

```bash
python3 tools/pack_cfi_data.py \
  --kmi android12-5.10 \
  --kdir /path/to/full-kdir \
  --out tools/cfi-data/android12-5.10
python3 tools/verify_cfi_data.py
```

更新 manifest 中的 `vmlinux_sha256` 等字段并一起提交；不要再把完整 `vmlinux` 提交进
仓库。`pack_cfi_data.py` 需要 `pyelftools`，仅生成资源时需要；`cfi_check.py` 需要
`pyelftools` 与 `capstone`。

## 5. CI 防回归流程

- `.github/workflows/build.yml`
  - 作为可复用的准备流程 `workflow_call`，被正式发布入口和测试入口共用。
  - `manager-test` 独立执行 Manager 单元测试并上传测试报告。
  - `build-lkm` 矩阵并行编译 9 个 KMI 后上传产物。
  - `cfi-check` 仅在正式构建（`build_kind: release`）启用：在干净的 Ubuntu runner 上安装
    `pyelftools`、`capstone`，先运行 `tools/test_cfi_check.py` 单测，再执行
    `tools/verify_cfi_data.py` 并使用仓库内 `tools/cfi-data` 检查全部 9 个
    `kernelsu.ko`；必须 **退出码为 0 且 JSON `status == "PASS"`**，
    `FAIL`/`INCOMPLETE`/`ERROR` 都阻断，不再把 WARN 包装成 PASS。
- `.github/workflows/release.yml`
  - 正式发布构建入口（正式版本 Tag `v*` push 或手动 `workflow_dispatch`，仅允许 `main` 或 `refs/tags/vX.Y.Z`，没有任何可跳过 CFI 的输入）；`release-signing` Environment 另有限定 `main` 与 `v*` Tag 的部署保护规则。
  - `package-release` 依赖准备流程全部成功（9/9 LKM、9/9 CFI PASS、Manager 单测），下载已构建的
    9 个 LKM，使用 `release-signing` Environment 中的正式签名凭据；通过共享的
    `.github/actions/package-lumen` 只打包一次 ARM64 ksud 与 Manager APK（当前正式范围仅 ARM64），
    v2-only 重签并调用 `tools/verify_bundle.py` 检查签名、包名、版本、内嵌 ksud 与独立
    ksud 一致性，以及 9 个 LKM 中的 package/version/签名哈希。
- `.github/workflows/test-build.yml`
  - 手动测试构建入口，复用同一套 `build.yml` 和 `.github/actions/package-lumen`。
  - 仅跳过 `cfi-check` 门禁；LKM、ksud、Manager 编译失败仍会失败。不使用正式签名凭据，
    而是生成本次运行的临时测试签名密钥和匹配的测试 LKM，产物以 `LumenSU-test-...`、
    `-test.apk` 和 `TEST_BUILD=true` 明确标识，不创建 GitHub Release。
- `.github/workflows/pr-check.yml`
  - 静态检查加入 `tools/*.py` 语法检查与 `verify_cfi_data.py` 资源完整性检查。
  - PR 的 `build-lkm` 上传临时产物，并运行同一套 `cfi-check` 矩阵；PR 不接触正式签名，
    但同样会拦住 CFI 不兼容的模块。
- 工作流中的发布身份（包名、证书大小/哈希）集中在 workflow 顶层 `env`，并同步到
  `kernel/Kbuild` 默认值；避免再出现“APK 签名 / 内核期望 / ksud 识别”不一致。

## 6. ksud 与管理器 APK 互认检查

之前签名问题的根源是三处必须同时一致：

1. **内核** `kernel/manager/apk_sign.c::check_v2_signature()`：只接受 v2-only APK
   （拒绝除 v2 `0x7109871a` 与 verity padding `0x42726577` 外的任何 signing block id，
   且只允许 1 个 v2 block），读取第一条 signer 证书的 DER 长度与 SHA-256 对比
   `EXPECTED_SIZE` / `EXPECTED_HASH`。
2. **ksud** `userspace/ksud/src/apk_sign.rs::get_apk_signature()`：解析 v2/v3/v3.1 并优先
   v2，返回 `(证书长度, SHA-256)`；管理器通过 `ksud debug get-sign <apk>` 后把结果用于
   dynamic manager 注册。它必须与内核解析结果一致。
3. **管理器 APK 与内嵌 ksud**：APK 包名必须为 `KSU_PACKAGE_NAME`，`versionCode` 必须
   等于同一次构建注入 ksud/内核的 `VERSION_CODE`，内嵌 `ksud` 的动态库必须与独立发布
   文件字节一致，且编译进的默认包名/版本可检索到。

`tools/verify_bundle.py` 同时镜像内核 v2 parser 和 ksud parser，并对 APK 运行
`aapt2 dump badging`、解包校验内嵌 ksud ELF 架构/版本/包名，以及校验全部 `kernelsu.ko`
中的版本、包名和签名哈希。CI 中当前 ARM64 打包 ABI 必须通过；`x86_64`、`riscv64` 和 ARM32 暂不构建。