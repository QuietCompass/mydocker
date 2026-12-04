# M4B 文件系统评测契约

## 状态与边界

本文件定义 M4B 的文件系统 fixture、copy/OverlayFS 与 native/OverlayFS 场景，以及
机器可读原始证据。它只定义测量方法，不把单元测试耗时、一次运行或调试输出解释为
性能结论。正式结果仍须满足本仓库 `evaluation/README.md` 的构建、环境、正确性和持久化
要求。

场景输入使用 `schema_version: 4`，原始 JSONL 使用 `schema_version: 7`。旧的 M3
raw-v2，以及已经发布过语义的 M4A raw-v3、M4B raw-v4 均不改写；加入独立、严格的
`GET /v1/storage-info` 来源证据后，当前 M4A/M4B 输出分别使用 raw-v5/raw-v6。因此这些
版本号属于评测格式，不等于 FileStore 或 API schema。

## 确定性 fixture

正式 evaluator 必须以 `CGO_ENABLED=0` 构建。以下命令在一个尚不存在的目录中创建
owner-only fixture，并向标准输出写出 path-free `FixtureIdentity`：

```text
mydocker-eval --prepare-filesystem-fixture /absolute/new-fixture
```

fixture 同时包含：

- 一棵供 byte-copy/native reference 使用的固定 rootfs；
- 内容相同的单层 OCI Image Layout；
- 当前 evaluator 自身的静态副本，作为 native 与容器内 workload 的同字节可执行文件；
- 对 source tree、binary、config、layer、diffID 和 manifest 的完整 SHA-256 身份。

每次场景启动前，evaluator 只读取小型 fixture manifest、验证 owner-only 根目录及 path-free
identity，并校验当前 evaluator 自身二进制摘要；它不会在 cold 正式样本前遍历 source tree
或读取 OCI 内容。reference copy 在计时边界内计算实际 source-tree identity，并在执行 native
workload 前与 manifest 绑定。全部样本结束后，evaluator 才完整验证 fixture 的结构、权限、
文件集合、所有内容摘要和 OCI 描述符；OverlayFS arm 此时还通过公共 `EnsureImage` 响应封印
daemon image identity。任何 post-sample 漂移都会使末行 summary 和进程退出状态失败。

fixture 路径和 scratch 路径只通过命令行进入 evaluator 私有边界，不进入场景 JSON 或
raw-v7。两者必须是互不重叠、无 symlink component 的绝对路径；scratch 的父目录必须由
evaluator 用户拥有且权限为 `0700`。raw 输出不能位于 fixture 或 scratch 内，必须是尚不
存在的绝对路径。evaluator 逐组件以 `O_NOFOLLOW` 打开其父目录，再使用 descriptor-relative
`openat(O_CREAT|O_EXCL|O_NOFOLLOW)` 创建权限为 `0600` 的文件；结束时分别同步文件与所保留
的父目录 descriptor，避免验证与创建/同步落到不同路径。

## 固定场景矩阵

签入的十个 `filesystem-*.template.json` 需要先用实际 `FixtureIdentity` 替换整个
`fixture` 对象，并把 `environment.id` 换成本次一次性 VM 的稳定标识。

| 比较 | cold | warm | workload |
| --- | --- | --- | --- |
| byte-copy reference | 1 个正式样本 | 1 个不计样本的相同 warmup + 1 个正式样本 | `noop` |
| OverlayFS | 1 个正式样本 | 1 个不计样本的相同 warmup + 1 个正式样本 | `noop` |
| native reference | 不定义 | 每种 workload 各 1 次 warmup + 1 个正式样本 | sequential、random、metadata |
| OverlayFS | 不定义 workload cold | 每种 workload 各 1 次 warmup + 1 个正式样本 | sequential、random、metadata |

Cold 场景要求操作者在该次运行前独立执行并留存 page-cache drop 证据；harness 不主动修改
系统 cache。Warm 只由同一 arm、同一 spec 的一次完整 warmup 定义，不能用另一场景或
历史运行替代。所有场景固定 `concurrency: 1`，正式基线不得把 warmup 计入样本。

## workload 与同步语义

所有 workload 输入都是严格 canonical JSON，再以 strict standard Base64 传递。支持：

- `noop`：仅用于生命周期和 copy/OverlayFS 准备边界；
- `sequential_write`：固定 block 的顺序写，随后 `fdatasync` 和目录 `fsync`；
- `random_write`：预分配并同步文件后执行固定 seed 的对齐覆盖写，再执行相同同步策略；
- `metadata`：固定名称的 create/stat/rename/remove 序列，最后同步目录。

native 与 OverlayFS 执行完全相同的静态二进制和 spec。workload 只输出一行 canonical、
path-free JSON，包含请求/完成计数、spec 与 binary digest、单调时钟 duration 和结果
checksum。OverlayFS workload 必须自然以 exit code `0` 结束；成功路径不能用 Kill 制造
终态。Kill 只允许作为失败清理，并须在 raw 中显式标记。

## 原始证据与比较资格

每个 raw-v7 样本至少保留：

- 完整 scenario digest、fixture identity、arm、cold/warm 和是否为正式样本；
- daemon/evaluator 的 Go build VCS revision 与 modified 状态；
- daemon image root、所选 OCI layout、fixture 和 scratch 的 path-free filesystem/device
  来源；
- page-cache、warmup、background-noise 声明；
- reference 的 ordinary userspace read/write copy 时长与 full-tree usage，或公共 API 返回的
  OverlayFS writable-upper usage 与 mount profile；
- OverlayFS 的公共 lifecycle operation、去除自由文本 Details 的 event，以及
  `snapshot_prepare -> overlay_mount -> bundle_prepare` 有序、带 duration 的阶段证据；
- 自然退出、失败时强制终止、Container/Sandbox 删除和 evaluator 私有树清理结果；
- 末行 `run_summary`，分别封印 lifecycle、event、cleanup、warmup 和正式样本计数。

公共 mutation 从首次发送起就必须在本次 event window 中有且仅有一个 terminal
`complete`；这也适用于 API 返回错误或响应丢失的请求。成功响应还必须与 terminal result
一致。缺失、重复、resume gap、身份漂移或 M4B 三阶段不完整都会令证据不合格。

只有 daemon/evaluator revision 相同且均为 clean build、存储来源完整、fixture rootfs 与
所选 layout、scratch 与 image root 的 filesystem/device 门通过、无 placeholder、样本与
清理完整时，才可写 `evidence_quality: "baseline"`。比较门要求 filesystem、major/minor、
设备 model 来源、除合法 per-mount `ro`/`rw` 之外的 VFS mount options，以及 canonical
superblock options 的 path-free SHA-256 摘要全部一致；raw 不保留可能含主机路径的原始
superblock option 值。

## 解释限制

- byte-copy reference 是 evaluator 私有外部参考，不是 mydocker 的 copy mode。
- reference 与 OverlayFS 控制面不同，不能把差值直接归因于 OverlayFS 内核实现。
- `snapshot_prepare` 是 image 已验证到 snapshot provider 返回的语义边界，不是更细组件的
  因果归因。
- raw 样本可用于后续统计，但本文件不声明 P50/P95/P99、吞吐量或提升百分比。

一次典型运行形态为：

```text
mydocker-eval \
  --socket /run/mydocker/mydockerd.sock \
  --scenario /absolute/filled-filesystem-scenario.json \
  --filesystem-fixture /absolute/fixture \
  --filesystem-scratch /absolute/new-scratch \
  --experiment-id <stable-id> \
  --output /absolute/new-result.jsonl
```

命令成功还必须结合外层捕获的 exit status、文件哈希、文件/父目录同步结果和 VM 环境清单
判断；JSONL 的末行不能自证其后的 close 或进程退出。
