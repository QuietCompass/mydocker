# 当前候选验收与 Agent 执行能力任务计划

## 2026-09-28 本窗口结束交接

用户要求整理进度，换模型、新开窗口继续。最新停点、精确源码/证据路径、已完成组件、
未验收草稿与接续顺序统一见 [M5/M6 最新交接](m5-m6-handoff-20260928.md)。
**M5 仍 In progress，M6 尚未开始。** 下方“正在运行”描述保留为历史过程。
AppArmor R5 只完成 VM start/pin；未安装包或运行 native，已正常关机并通过磁盘/基础镜像
闭合检查，所有 action flags 已关闭。主树/WIP 源码与原 HEAD、索引未在交接整理中改变。

## 2026-09-28 恢复执行

用户恢复目标：完成 M5，并实现及验收 M6。**整体目标 Active；M5 In progress；
M6 Not started。** 下方暂停段落保留为历史交接，不再代表当前任务状态。

已核对最新实现仍在 `/home/steven/m5w/storage-20260908`，主树与独立树的原
HEAD、索引和用户改动保持不变。从下方最新 TODO 1 继续：补齐 legacy
`InspectTargetSpec` 的原件、Unknown、Clone 和关闭后调用边界，再冻结并验证 c4。
证据目录为 `/home/steven/m5q/storage-admission-20260928`。

**本轮已收拢 c4：`3eef87e0061edf61ee1fa7aea765a999d299f774`**，独立候选
`/home/steven/m5q/c4` 的全仓普通/Race/vet、rootful-tag 空集编译/vet、mod/build、
diff/gofmt 与 455 个具名函数注释检查均 exit 0。独立 `/home/steven/m5q/p4` 保持
883 个候选原文件哈希，六相关包普通/Race/vet 也均 exit 0；未运行特权测试体。
新增反例修复了 `InspectTargetSpec` 最后读回中取消或目录替换仍返回成功的问题。
[c4 原始证据、保留失败与源码包](/home/steven/m5q/storage-admission-20260928/README.md)。
目前开始 c4 后的 no-admission 永久撤销增量，仍在上述独立实现树中开发；它不属于
c4 已通过范围，不修改 c4 或原索引。旧 TODO 1/2 已完成，继续 quota 生产链路的 TODO 3。

c4 后增量已加入完整四 receipt 的未准入永久撤销：Snapshot 先持久冻结获取，独立
consumer 保存终止并核对当前缺席，实际完成后才能删除空的原目录并退休配额。
另补 `TestRootfulStorageOverlayComposition` 的四分支真实内核入口和独立 opt-in；
现已冻结为 **c5 `3e50d16998d3b43e9cd049a964d0900822d73a6d`**（896文件），
`/home/steven/m5q/c5` 全仓普通/race/vet、实际tag空集编译/vet、mod/build/diff、
32个Go文件格式和207具名函数注释门均exit0。独立peer也已封存通过；生产源码全等，
最后新增绿回归单独补验，范围与原件见
`/home/steven/m5q/storage-composition-20260928`。正在为原生组合入口创建全新VM/磁盘，
原生体尚未得到通过结论。
开发审查保留了两个实际反例：最后 mountinfo callback 后陈旧 absence，以及最后
allocator callback 替换控制原件后清理仍 unlink；修前失败、修后独立通过均已保留；
这两项结论属于c5，旧c4原件未变。

c5 原生组合 **exit1**：未准入撤销、已有票取消、prepared 转 Release 三场景通过，
mounted 在 copy-up 检查失败。现场只读 FSXATTR 证明 copy-up regular file 已属于
原 project60003，lower 未变；错误在测试复用了要求目录 PROJINHERIT 的 helper。
原 build cache 路径失败、独立恢复、suite 原始输出及停止子盘全部保留，未原地重跑。
正常停机/runner exit0/两盘检查/原 golden 和 base 摘要复核通过，但最终checker exit1。
失败清单 `storage-composition-20260928/FAILED-RUN-MANIFEST.sha256` 的SHA256为
`c5c3906ee8e9536101e0fde540dc32ac36e4740032f725639e0c8c0b817a6934`。

修正 regular-file 项目读取及测试 typed-nil 清理，并完成保持旧 wire 的纯策略提取后，
已冻结 **c6 `5391981f3bfb05c677f2e42f40afcea2dce251c3`**，位置 `/home/steven/m5q/c6`。
新 `internal/storagepolicy` 由 allocator 实际复用，尚未开放任何公共配置字段或改变schema；
后续 domain 可仅依赖纯值策略。不是修复一个已存在的生产import循环（实际没有该循环）。
c6全仓普通/race/vet、实际tag空集编译/vet、mod/build/diff与格式/58函数注释均exit0。
原生R2四场景无fail/skip，独立复核、正常停机/两盘检查/原资产复核通过并封存：
`/home/steven/m5q/storage-composition-r2-20260928`；341文件manifest SHA256为
`f502231fe9224acb4a5d0db9e81120328345eb7d84130f75554842942ddc4c8c`。
R2首次checker错误使用结构体字段顺序；按真实ownership canonical摘要修正，保留失败，
七项普通反例和实际Go向量/原native值链独立复核均0。c5不转记通过。
本结论只覆盖host-only/sameboot/synthetic rollback；不覆盖生产quota/M5整体/M6。

c6后继续实现完整只读consumer库存，保留全部head/next/dispatch及取消撤销原件，
为后续恢复图和clone获取集合提供输入；同时提取并实际复用原Workspace强退出/cgroup
静止核验。两项整包普通/race/vet和独立审查已过；库存peer保留了最后observer后同inode
目录chmod仍返回旧摘要的实际red，最终callback-free birth metadata核对修后通过。
这些是c6后的开发验证，不属于c6冻结/原生通过范围。

另将新keeper/init的bootstrap cwd固定到host `/`，绝对artifact与显式argv/env不变。
普通嵌套真实子进程证明不继承偶然cwd且env复制不受调用方改写；slim整包普通/race/vet
和独立审查均0。不迁移旧活shim、不改旧config wire，也不据此签发quota引用排空。
allocator/Snapshot/consumer三方storage-only联合恢复图已实现；完整Store和launch原件
仍需另接。两轮完整原件核对保留所有pending/retired历史，dispatch未确认不会转成
absence或可用状态。filesystem整包普通/race/vet均0；独立使用R2的75份原始journal
离线回放四场景及错配反例也均0，不改R2原字节，不计为新的native结果。
已冻结 **c7 `ad0f223d8fdd49544e22e30cafed13ded1eeb8ec`**（18个变更文件）；
原HEAD/index及源码不变，全仓普通/race/vet、tag空集编译/vet、mod/build/diff均exit0；
14个Go文件格式正确，910源文件测试前后全等且candidate clean。
源码bundle SHA256为 `d2163c196786fc2623a5fc8ea2eecde0e14c6c3ed8115ca2e146e2307892b19a`，
116具名函数注释检查exit0。准备材料在 `/home/steven/m5q/storage-recovery-20260928`；
全新原生run工具位于 `storage-recovery-native-20260928`，13项工具普通检查通过；
新VM UUID `7fbdd226-de41-4aa6-a374-59d6e7eb1fdc`、port22240和两个全新子盘，
授权preflight与单次四场景suite均通过，无fail/skip。独立构建输入 `/home/steven/m5q/n7`
clean且全部910源文件与freeze相同；不受WIP后续修改或普通测试临时目录影响。
新VM已正常关停，runner及两盘检查均0，基盘原hash未变；原boot为
`d6253cd6-82cf-40ab-902b-af57ae7bd2fc`。四份恢复图项数1/2/4/4，四项目最终retired、
零usage，source/staging/targets空。首次最终checker与独立复核均0，未重跑suite。
384文件manifest SHA256 `e88047a7c41cf4ed48202f38e8d0da3a632c4672f64df66cc8b151bcdd617eba`；
summary SHA256 `bf136f62799514dc7709586a06ac6852efd46bad93e1dd79a034503afbdcec12`。
原生树已seal，不再写入；结论仅为storage-only图与host-only组合正确性，不是Store/
launch授权、生产quota、crash/reboot、M5或M6完成。
candidate独立审查也通过，报告SHA256为
`11deedc1702bcd89ce09f2f5c50f3bf893cabf9fe0f0a1ff9b49e0a6aac84f1f`；
原R2的341封存文件全量重新校验无变化。
后c6开发与peer证据集中于 `/home/steven/m5q/storage-policy-20260928/evidence`。

post-c7开发另发现原launch journal接受校验和等价的重复/转义重复/大小写别名JSON。
四个真实回归red已保留，改用strictjson后全部green；slim整包普通/race/vet均exit0。
读文件关闭错误现在使结果无效（尚未故障注入close错误）；原规范v1字节/schema/转换
不变，原坏文件不自动改写。证据在 `evidence/journal-validation-development`。
此后续修复不在c7中；并行实现的daemon holder强身份原语也不在c7中。

post-c7的Snapshot/consumer提前runtime用途选择已完成整包普通/race/vet及两方独立
反例复核，全部0；完整create原件先源durable、再consumer durable/readback、最后源
复核。缺源不从consumer补造，旧host路径含改名alias全部拒绝，selection-only仍无
target/mount/export/cleanup权限。Snapshot库存7、consumer库存2仅在选择存在时使用，
旧nil wire不变；storage-only联图显式拒绝runtime选择。source-only8文件仍在cap15内。
保留两项修前red：source discovery首次进入未初始化锁表的panic（已在取锁前验gate），
以及consumer旧RecoverPreparation误将alias当作无历史（已按完整binding拒绝）。
source evidence位于storage-policy任务的runtime-choice-source-development，peer在
storage-recovery任务的runtime-choice-source-peer；consumer evidence/peer均位于
storage-policy任务。独立 **c8 `9a0aa339ddec83772efe167ffc553320a991db45`** 已通过
全仓八项普通门，26个Go文件格式、211具名函数注释均0；921候选文件原hash不变、
candidate clean，原WIP HEAD/index保留。bundle SHA256为
`3e5c699d43ec0849a1135bc85b5e14fce9b2ef6fa6140d9dc0e3237d8d85bb11`；摘要位于
`/home/steven/m5q/runtime-selection-20260928/evidence/acceptance-summary.json`，SHA256
`d5507ba6049ab5dfd67b69d8fe861598a332be70090932ac96d9cb8aac37cd27`。无新增native结论。

c8后开发正在接独立runtime prepare/intent/arm/dispatch/mounted原件与真实底层作用，
Snapshot先存完整consumer birth、再持久arm后借四FD；RuntimeMounted仍不授rootfs
导出/launch/cleanup。source完整前缀11文件，inventory8；consumer完整前缀5原件、
inventory3；旧host API与storage-only联图继续拒绝全部runtime标记。source两包普通/
race/vet与独立27反例复核均0；consumer两包普通/race/vet也均0。root审查发现末epoch
observer越过source Verify的确定性窗口，修前实际mountCalls=1；修后将observer前移、
末尾仅native/raw校验，red/green及最终检查完整保留，独立root按修后12hash复核通过。
上述源码与首片empty-only acquisition已冻结为 **c9
`654487d1c1e643ae9fcfd8884f1b91c0698e9d25`**，独立 `/home/steven/m5q/c9` 的
全仓八项检查全部0；35Go/335具名函数注释检查0，937源文件hash稳定、candidate clean。
bundle SHA256为 `e436bd92d4603a02e26034be19e45286bdcfe2bf9f07680d820a335bc0e34f82`；
摘要 `/home/steven/m5q/runtime-mount-launch-20260928/evidence/acceptance-summary.json`
SHA256为 `e374c7914e6138f5d024465ca612d93846b94d4b885faa620b7928684c243b62`。
launch peer修复了v7 config有而journal丢失时补造intent，以及temporary nsfs close错误
未sticky两处边界；8组c8/current旧wire字节/摘要全等。没有新增native结论。

c9后 runtime只读恢复图保留完整11phase，filesystem普通/race/vet全部0，独立peer全部0。
非空init acquisition schema2登记全部physically-mounted原件，独立Store全create绑定
与三方图核对；整次真实launch到strict close保持同一Store.View，避免晚期physical
observer与rollback写入穿插。root shim/slim整包普通/race/vet全部0，独立peer全部0；
12组c9/current固定历史nil/empty配置字节与摘要全等。开发摘要
`/home/steven/m5q/runtime-inheritance-20260928/evidence/summary.json` SHA256为
`e854c6f4e467e7fad4bf716743c963af5abd70ae2dcbc7955e800f5afec7fe0f`。
外部Executor pipe夹具的显式testdata普通/race/vet/build及独立peer通过；peer摘要SHA256
`4640cb15c96af3385a614c184e0d9e327e2989cd4ec68890023ae264ae09b2a9`。
三片已经冻结为 **c10
`2da885a35949b0c47445279bc825dd8046b94fe0`**，独立 `/home/steven/m5q/c10`
全仓八门与显式Executor testdata普通/race/vet/静态build共12门全部0；21Go格式和156
具名函数注释通过，957原文件hash不变、candidate clean，原WIP HEAD/index保留。
bundle SHA256为 `1d20fa008a2e41184fe83a667a5feb779c4516bfc0c1c8b7e519e1ce4625f765`；
证据位于 `/home/steven/m5q/runtime-inheritance-executor-20260928`。这些不是native结果，
也不打开生产quota policy/export/borrow/drain。
old ready只恢复原进程和原继承集合，new intent仍要求当前全集；非空keeper暂拒绝。
这不开放生产quota/rootfs导出/borrow/drain。c10的外部Executor pipe单次真实套件已在
独立fresh KVM通过且无skip；UUID `263f8019-027c-4a19-b5fa-401696abcf63`，boot
`9fe63817-b57f-4458-abbd-fe6b1a87b57f`。39个host阶段全部0，原44个guest文件、
两运行二进制构建/前后/归档hash、完整输出、t.Cleanup后fixture缺失、正常停机、
子盘/base检查及root独立复核均通过。证据 `/home/steven/m5q/executor-pipe-native-20260928`
已封存，413文件manifest SHA256 `5508d3e2ceeb3ec01eb41149b726d714c2b833cbda518112a96ef56d1800f923`，
summary SHA256 `b47bcf593fdf6886cf07e2b80b630e6f1a821f82d93949f52ea56d207d9c3e2f`。
只覆盖受信pipe/EOF，不包括PTY、后台/cancel/deadline、E/C隔离、quota继承或M5/M6完成。

c10后开发分开推进：沿原launch journal v3登记实际PID/mount捕获及mount Inspect的
临时借用，最新closed批次按严格sequence/checksum折叠，未决批次不能清零；整段保留
Store.View及strict close，旧v2不原地升级。作者14顶层/40含子新增场景及root独立
5顶层/16含子复核全部0，整包303含子0、race/vet0、13组旧wire字节/摘要一致。
证据 `/home/steven/m5q/runtime-borrow-20260928`，author summary SHA256
`714139f953e01910bc00c8c97da9056cbcd9f1749bc147d9fc8b4fa6b541969d`，peer review
`acf443a5e1e19532c71f41c3e24b3801c5a1f6f549858e241d1fe1ed764bf5da`。尚无rootfs/helper/
Workspace借用、pin、holder退出协调或drain/release权限。另新增cgroup I/O低层
创建/全设备读回/io.stat五文件；peer发现取消后仍可能写父delegation，已修新路径
每次写前检查并补7种取消阶段回归，r2普通/race/vet/diff全部0。保留pre-fix失败，
r2摘要 `f6afe56c64de07ffb91d4e3f180e57d51bf33079c8cb7d2c6229016c5300f0cd`，peer原样
red→green已确认，5顶层/33含子独立场景、整包ordinary/race各126含子及vet全部0，
review SHA256 `d446f05d5f8dfe4e42de9bff7657d116f8c020e6cff8232cacde0a188175fc9c`。
无公开策略/持久receipt/backing-device解析或native限流结论，证据
`/home/steven/m5q/io-primitives-20260928`。LSM依照既有E/C计划实现独立AppArmor
内核可行性夹具；普通主机仅编译/纯测试，真实策略加载必须另行新VM，不冒称生产接线。

当前 borrow 9 文件、I/O 5 文件和 8 份负责文档已冻结为 **c11
`01bc5b4e8042ca3671d60541922949f0d4df442b`**（父c10），独立966文件候选的12门全部0，
14Go格式/153具名函数注释通过。WIP HEAD/index/分支与所选来源文件保留；并行新夹具未入此候选。
证据 `/home/steven/m5q/runtime-borrow-io-20260928` 已封存：summary SHA256
`ed7f98b9c351e587e3dc2f3730c1a4370eae1f24d75b646af26e0b29222d4138`，52文件manifest
`2b6e3fc260696c675f6539728172a0eed805b78e2e7426afe413a5c2c7b05fc8`。无c11特权或M6结论。


AppArmor 11 个实验夹具文件、I/O 3 个夹具文件及 3 份负责文档已冻结为 **c12
`ef8ee451cbb4a57c6a59818fb6a483d7b3877bdc`**（父c11），独立980文件候选的15门全部0；
全仓普通/race/vet、rootful空集编译/vet、mod/build/diff、显式AppArmor普通/race/vet与
Executor普通/race/vet/static build通过，11Go格式和82具名函数注释通过。WIP HEAD/
index/分支与选定来源文件保持不变，未包含正在开发的rootfs导出和bundle。
普通验收 `/home/steven/m5q/ec-io-fixtures-20260928` 已封存；summary SHA256
`bc6bd3c616172458408f87f37c5046d00d6c1fce995e2e792efd0972111eec89`，56文件manifest
`676b48299f42ad8df4bc1a984aead8476689e99dc6cd0657fd4fca7c636248e7`。
AppArmor peer修正实验E↔E proc mem所需trace权限及limits单位/边界解析，C和生产权限未放宽；
另新增三个保存场景前后/卸载前policy原件的调用，root已核对精确差分。I/O peer修复最后
observer目录替换及raw/typed读回错配；原red与最终green均保留。此时无c12原生结论。

I/O新VM工具已独立复核，12作者测试与3独立测试均0；独立实际执行mock身份guard，
外来UUID/boot/vendor/kernel全部不能进入动作体。review SHA256
`4dafa7ea6872b600b144d7675e7f3ad7139a3c6b46e788e4c01ca23b70fbd690`，工具peer路径
`/home/steven/m5q/io-primitives-native-vm-peer-20260928`。已授权同c12新专用VM的单次
四轴底层限流实验，VM UUID `041a892a-e300-4c22-974a-17be3ab942eb`、port22242、独立
1GiB全virtio盘与新filesystem UUID；准备、执行、回收和关机结果仍待完成。
I/O该run已完成但未通过：suite exit1，报告I/O controller unavailable，四轴子测试未运行、无skip。
准备后的原controllers含io；失败时未存原controller文本，systemd重算只是后续准备修订假设。
36份guest原件、980源码与2二进制绑定、无子cgroup/数据文件、正常关机/runner0/Power down、
两盘检查/完整OS三层链/原基盘未变均核验，未重跑。250文件failed manifest SHA256
`f290d4adb3cd49556d264e034b13b1d7ed0f4f0b2862d217114eea16c2b3ce05`，failure summary
`1fff9f99745a8d6b2865107905b9c8b4822d72047f9f5a65c48d694f92bb937e`，原树已封存。
R2仅另建新工具目录，拟显式声明VM中的systemd I/O需求及阶段原件，待审，不改c12夹具。
AppArmor工具r2独立peer已通过，修复缺失最终OS链原件仍通过的问题；peer review SHA256
`5ed361a23feb91dec51fcb606e1d71c22bb06835276ca5a273e99f16c79afaf3`。root已授权新VM
UUID `0c07b20f-5ae4-4f0f-8dd0-158da500bcf8`/22243仅start/pin/只读初始软件与策略库存，
尚未授权包安装、native.prepare/execute或实验profile加载；固定signed package closure待原库存比对。

并行runtime rootfs导出7新文件作者整包ordinary/race各2712含子、vet/格式/37注释均0，
原191文件等c11；R1证据 `/home/steven/m5q/runtime-rootfs-export-20260928` 已封存。
root独立peer新增最后root身份observer后替换Upper/Lower、strict close后替换Upper三条
真实失败，组件错误返回nil；上层Snapshot源复查可拦截，不声称完整路径已被绕过。
R2已补callback-free源FD/路径尾部复核，3包普通/race各530顶层/2734含子、vet/格式/41注释均0。
root原样2顶层/4含子peer普通/race及3包vet全部0，三个原red均green；R1原件保留。
R2作者summary SHA256 `377ba31d6c7806f4d857a33b8acabd89398471f47c26a1c9d370c0682bec0fb2`，
manifest `d12eafe2a9e7ac371e05e8a9e55adba85b6af035d035788c9a66900b16560e2b`。
未纳入冻结候选或native通过结论。
Bundle v7纯值接线7文件作者56顶层/215含子ordinary/race与vet均0；独立peer62顶层/
247含子普通、6顶层/32含子独立race及vet全部0，旧六wire完整字节/摘要等c11。
v7保持Path/ManagedRoot空，RootFS只绑定snapshot/evidence，实际路径只在durable借用
窗口中出现；旧v1–6明确拒绝新字段包括null。peer review SHA256
`fc88ea0aa832b1bb4d31b36faa5f573ed683705d4b0b587b7a49a7d2990e919c`，证据
`/home/steven/m5q/runtime-rootfs-bundle-20260928/peer`。生产Store/engine/filesystem/
slim/shim/namespace helper贯通仍未完成；M5继续进行，M6尚未开始。

同日后续：I/O R2 新 VM 已通过四轴底层强制约束及完整闭合；run
`io-primitives-native-r2-20260928-vm`、UUID `8f264524-dd91-491a-8510-9fcc0eaa7efb`、
boot `90e7b565-4afb-4c1c-ba7a-0b637d44a695`，仍为同 c12/980 源文件。显式 guest
runtime-only `system.slice IOAccounting=yes`，保存六阶段 controller 原件。初始 prepare
因根 cgroup 无 cgroup.type 失败，尚未格式化/运行场景；原目录与诊断保留，独立 R3
工具仅接受该 root ENOENT 为 null，其他读错误仍拒绝。R3 peer 7项、作者5项均0。
唯一 suite exit0，四轴无 fail/skip，74 guest 原文件、源/二进制、正常关机、两盘检查、
完整 backing chain 与原基盘未变均通过。363文件 manifest SHA256
`374052522bbe5dc1d640a50bda9f2a98268de94ccdb78e8752d3596d29a5dce0`，summary
`215330fe746ece16059d53d06f5f8ef9e33b9c4f65262fc9213a5faea6088414`。首次封存只读
核对误将 ready operator 对 disabled hash，先于写入失败；按原授权 ready hash 校验后
完成，记录保留。结论仅为整块虚拟设备 direct I/O 原语；公共策略/workload 接线未完成，
耗时只作正确性诊断，不是 M6 benchmark。

AppArmor 首个 VM 的已认证离线 23 新包事务完成，664 原包版本/状态未变，策略完整
blob/模式/服务保持原样；实际触发器包括 ldconfig 与 man-db，早先只列 ldconfig 的
提案偏差明确保留。初次 proc reader 大 read 导致 ENOMEM，prepare 前无 suite/profile
副作用；经独立审查的4KiB分块读取器继续后，唯一 suite 因 GCC 找不到 plain `as`
在编译夹具时 exit1，五场景均未运行，无策略加载。正常停机、源/二进制/基盘闭合通过，
成功 checker 仍1，失败分类 checker0；663文件 manifest
`20d3fefa360a7ff8b505c63f0d9436128f5bfa4b8070236b78a10c5acc9299d0`，summary
`ab7d82e2a0e127f99d02215e9a8fdad135bc731e52b2f92f6d2ab8089d87b04a`。新 R2 目录
计划增加唯一 binutils 前端包（24包），并在 suite 前实际编译固定 C 的四角色而不执行，
明确核对所有触发器；工具准备中，未启动新 VM，不重跑旧失败树。

runtime rootfs 新准备链已接通开发实现：provider/filesystem/engine 13文件驱动真实
reserve/publish/runtime mount/bundle v7，engine 严格五原件前缀后传递根 binding；
3包普通/race各221顶层/790含子、0skip。初次长目录的UDS测试路径超限保留，短目录
重验通过；vet 首次因测试复制锁1，改构造器后vet0。slim 联调发现完成Create整体Adopt
会使纯receipt helper误拒绝，新增同adoption精确只读比对，混合/改原件仍拒；定向
20顶层/165含子普通/race及vet均0，独立focused复核进行中。初次创建仍要求pending。
R2独立composition peer 4顶层/19含子普通/race与vet0，六组旧provider wire字节摘要
等c11，review `3275b8ed18fa5b62884d8da9e3c5402267b9f86d37251f9e85d2778b135f34a1`。

shim/isolation/cmd 26文件新增config8/requestACK4及真实源/最终根读回，专用helper
须严格FD关闭和实际线程退出才出ACK；Start/Release保持关闭。作者3包普通/race各
321顶层/1226含子0skip、vet0；28组旧wire等c11。root独立并发重试与重签错误ACK
2顶层/7含子普通/race及vet0，无确认问题；peer review
`14e090cf21fbaa6df1a27d21f163cb3e81f20646f071000f2900c11bdbb10b96`，40文件manifest
`625bb0c3b66e8f7187c1482a70d0849bf8bd367ca4b780e8a5bf4903e9bc8477`。slim 新journal4
准备窗口与Created检查仍在最后联调/独立复核；这些尚未冻结为新候选，也未原生验收。
执行guard、全引用drain/cleanup、公共policy与Workspace配额依然待接线。

c12 后准备链已冻结为 **c13 `56d84baea62e9a802dce2b03b9ccfe29ed28c328`**，
外部 `/home/steven/m5q/c13` clean；65代码/fixture及5文档，共70变更，1017源文件。
slim peer发现并修复回调错误被违规adapter吞掉，以及真实重签source_id root receipt/
第十Store receipt被局部比较误接受两个问题；原red保留，修后独立7顶层/18含子
普通/race/vet0，11组旧codec逐字一致。作者最终107顶层/331含子普通/race与vet0。
Created adopted的纯helper focused peer另4顶层/27含子普通/race及vet0。

联合最终全仓普通2406顶层/9696含子通过；初轮全仓race通过（2403/9687），最终两文件
修正后slim/engine/filesystem/provider race328顶层/1121含子通过，其余源码字节未变。
全仓有两项明确skip：subprocess-only辅助入口及临时FS不更新atime；未伪报零skip。
实际rootful tag空集编译/vet、普通vet、依赖校验、三个runtime/evaluator普通及静态
构建、63个Go文件的gofmt和673个具名函数注释、diff均0。
首轮tag命令误指向只有说明文档的integration/rootful目录而exit1，修正为全仓编译后0，
原失败保留。fixture显式普通22顶层/125含子通过，cmd包无测试；无fixture测试跳过。
联合证据 `/home/steven/m5q/runtime-rootfs-joint-20260928`，107文件manifest
`4ffc88a7b4369c90dd5644e50956487f33f8c663b049de0e1fe2fe498ac7f7c6`，summary
`2e582ab35ecbc0ec9a8e3bf8af21c6e8763d3a393135634ba0b3bb08ca018818`，bundle
`50724c0ed4dbd8ea2e7dc2d7aac4f1c514f3d250aad6c6abfd5ed428a876512e`。
这不是c13原生rootfs验收；Start/Release、drain/cleanup/retire和公共policy仍关闭。

storage guard config9/bootstrap/tracer 7文件已完成独立复核并复制到WIP，旧config8
不升级，factory/Wrapper/slim仍关闭Start/Release。作者shim/security普通及race各
222顶层/1284含子通过、0skip，vet/cmd编译/gofmt/79具名函数注释检查0；32组旧wire
及digest完全相同。root独立测试逐项删除全部BPF操作数并重算外层bootstrap摘要，
另验证argv/cwd等非policy原件变化在最终检查前被拒绝；普通9顶层/38含子，独立race
2顶层/6含子、vet均0。peer `/home/steven/m5q/runtime-storage-guard-peer-20260928`
review SHA `061b0fa954edfee79d0236fba44fce9a91ca10bffe794df4a36c289e697f27fd`，
17文件manifest `a00cf84faf378fb27a4b340c17a866402426a188aa70b869150f8dd9ff54755a`。
作者树封存，WIP HEAD/index未改。负责行为的storage/isolation文档同步更新。

完整runtime引用库存/排空仍在实施。fresh journal5 与完整只读库存已完成作者及独立
复核并复制WIP：实际clone FD的cgroup incarnation、原holder先持久open，inner严格
关闭和outer parent.Close后仍持同gate/Store.View才CAS closed；旧v1–4不迁移。
root独立反例证明同字节替换dispatch/closed记录的inode仍被误收养，修后复用原
sync前后native inode guard，两分支通过。panic路径亦已有实际EnsureInit反例。
作者27输入全等，三包ordinary/race各353顶层1692含子、0skip，vet/编译/格式/397注释
均0；59旧wire/codec逐字相同。summary SHA
`152214c10dec17cafd7e37d1488bafce50287d4fb632776c25333b976efaf371`，289manifest
`ef216791788d0ca922b421fefed5f4eb13cb93fdf19dbe950d9f2d47feb12b4a`。
root peer普通/race各23顶层76含子、0skip，vet0；review SHA
`7c715639fabcc7a3849c135b200cfa4dd9e2ad3066d62be2d58f7e1c4c9fb9d1`，23manifest
`c77dfda5132aae5a0dcbd7cfaf3164b1322a1af6b06103c29a14396cdfed5b2a`。
原失败/三个中间门都保留，不冒充最终输入。Start仍关闭；库存不授予全引用drain。

AppArmor R2工具经43固定输入/124作者原件、5独立测试+2transaction测试/18负例核对0，
启动第二台专用VM UUID `8566192a-9671-46a8-959d-cb11f50bbb2f`，boot
`89b02ba4-8aef-44d7-b70b-a1dc6d71ba08`。初始664包、完整触发器/策略、24固定deb
staging/cache与无hooks离线simulation均0。安装前完整服务比较发现fsckd由running
变为inactive/dead而停止；只读日志确认其30秒空闲后正常退出，Result/ExecMainStatus
为success/0。没有安装、prepare、C编译、native套件或profile加载；不能算场景失败或
通过。保留外层exit1，正常关机、disk check/完整chain及base原hash均0；失败summary
SHA `5d65235ad5291009f27f30559bcad8c7bde74864d055b96f6d0b3c254e8e2f5d`，358文件
FAILED-MANIFEST `97cc0272bad1b1f72c3cf65a67020bce54a4b0a21d47b867e6538fc30e1f7471`。
R3独立工具peer及全固定输入检查0后，启动新VM UUID
`3d822587-7416-45b5-a1aa-e76fd8a788a1`，boot
`e2c9b2c6-221c-4ff7-bbbc-5b85c18b053b`。只读fsckd就绪检查及初始库存0，随后
第一份before库存发现snapd由active/running转inactive/dead，完整服务比对再次拒绝。
这次在package staging之前停止，0 staging/simulation/install/prepare/compile/suite，
不是原生场景失败或通过。实际unit明定SuccessExitStatus和RestartPreventExitStatus为42，
实际journal显示正常standby、等待socket activation；Result=success、ExecMainStatus=42，
不能改写成0。只读unit/socket完整原件、日志、外层exit1均保留；正常关机、diskchain/
check与base hash均0。240文件FAILED-MANIFEST SHA
`26ee5c4327ef62b1199e17a77b02b91a1f64765873685d40b68a50dbddaeec71`，summary SHA
`1062e9c69507b80d2acedadb993a89610e23156ce41595a54eb0dbe352f7dddf`，位置
`/home/steven/m5q/apparmor-ec-native-r3-20260928`，旧树已封存。
R4分别固定fsckd成功0与snapd正常standby成功42，并绑定实际unit/socket原件、
无DropIn及完整服务稳定快照；未停止/mask/restart服务，未放宽完整前后比较。
新VM UUID `45af0823-517a-4e09-bf17-52537e489986`、boot
`9d91c0cf-cbdc-4004-9d63-486c8c70ad9a` 的71项资格状态均0：离线安装固定24包，
原664包不变，四角色静态C编译及独立采集后ELF检查通过。资格summary SHA
`010e7509ee80792e8b8688ccea7b56f01dba05d813335d84ccd830ba6c65f2ea`。
随后唯一native套件返回1，在 `invalid raw ABI` 校验处失败，五个行为子场景均未开始；
实验profile按失败路径保留至VM销毁，没有重跑。失败ABI原始字节未落盘，不能从报错
反推其值；after环境及后续source/bin/journal证据缺失，不能宣称清理成功。固定success
checker返回1、typed checker因缺direct-stack原件返回2，均保留。46项归档逐字核验、
正常关机、runner、disk check/完整chain及基盘原hash核验均0。失败summary SHA
`435c39f16341ecd916751c88abc4a695f7f01ba93209d807d5c8f1dfd3079018`，554文件
FAILED-MANIFEST SHA `724edb1069a0cfbe91d4467fc9c77799d92405b55d22b3afeaf12e761c0a29ba`，
位置 `/home/steven/m5q/apparmor-ec-native-r4-20260928`，已关闭并封存，后续需独立诊断。

独立诊断确认固定 Linux v6.8 的 `seq_rawdata_abi_show` 输出 `v%d\n`，实验源码及
外部 checker 却要求裸十进制；依据为
[内核原始接口](https://raw.githubusercontent.com/torvalds/linux/v6.8/security/apparmor/apparmorfs.c)。
这确认格式不兼容，不能补出R4未保存的实际字节。7文件窄修现已形成独立候选
`7ee94da69f97f97d450907760130e4fdaf31ffdb`（parent c12），983源文件，bundle SHA
`5961d571728c604afda9e798695c76841dc81ec873b3a3f20857f8d39ab58d77`。只修改实验
ABI格式与只读诊断trace：成功/失败处理前独占保存真实names/link/bytes/error，任何
读取或保存失败仍返回零verified originals，不凭partial trace卸载profile。原策略、C
代码和生产security未改。作者普通/race各14顶层143含子，独立peer新增全部观察边界
失败及两轮valid revision变化，普通/race各16顶层175含子、0skip；实际
`mydocker_rootful` tag空编译及vet均0。peer第一次使用无关tag的命令保留但不计rootful
证据。作者review SHA `338d333b2c143785d7891e3498b32a7eea48f7d2df533614edaa4d66a70258ab`，
peer review SHA `a7f92548d8a21dccd2e7bbeeea096a158687eedcd7ae5eafe72ea37db0d6dad7`。
候选位于 `/home/steven/m5q/apparmor-abi-candidate-20260928`；未启动新VM。外部新工具
仍须修相同ABI假设并验证完整trace，不能沿用R4成功checker或改写旧封存。

runtime consumer正常删除逆序已在独立 `/home/steven/m5q/rd13` 实现并独立复核后复制WIP。
首次完整drain后保留五项逆序记录，ordinary unmount、原target empty-only rmdir、
实际absence和同boot重试均与旧host scope分离；前向导出/借用关闭。11个定向顶层
普通测试通过，包括每个记录前/后丢回复、真实临时文件部分JSON、EBUSY、非空目录、
同字节控制inode替换与旧drain替换拒绝。三相关包普通/race各364顶层2258含子、0skip，
vet/diff/gofmt18文件/126具名注释全0，1025原件前后全等；48manifest
`60aed932066bdf0f1eed5f3378af69933d62587ff7e9c384653c013fa290f1a5`。
独立peer5顶层28含子新反例均0，bounded普通/race各21顶层92含子、0skip，三包vet0；
review SHA `9c964009befe19b7956fe43379d4d02ef84bbeb0f8c447102583ec3421b6d37e`，
35manifest `0ba901ca157cac058e959c86ca96ef3fb3d71eb0d4cf59af5049ea57eebbeb7b`。
27 closure/inventory/guard与18consumer源码限定复制，WIP HEAD/index保留；storage文档
已合并，不覆盖原guard说明。Snapshot fence、
全量Store/launch/cgroup排空及source退役尚未组合，因此不授予生产Delete/Start。
证据位于 `/home/steven/m5q/runtime-overlay-inverse-20260928`。M5未完成，M6未开始。

source fence组件已完成独立实现及peer：snapshot普通/race各245顶层921含子、0skip，
schema8原库存decode/Clone逐字不变。7文件作者summary SHA
`7ef3333f6526dce5e902f599091a063d0405497a0d9d5d95e05ca07ca7e68b62`；peer review SHA
`6f0e849b0faeaa577fa00a7e8e45c072f22581e65342d1c8954b321d5826a02c`。随后扩展的17文件
source Release/Remove R1虽通过已有普通门，但作者新增确定性反例发现：scoped observer
把已打开的嵌套payload目录移出源叶之后，递归删除会先通过旧FD删除迁出文件，随后才
报错。R1被此反例阻断，不可作为删除验收通过。正在以新R2副本补全每条已打开的
parent/name/child祖先关系核验；原17源、原始red与R1检查保留。独立peer同时验证首个
source drain顺序、缺前驱、重新签名的foreign delete和close失败；最终需以R2重新收口。

根代理的独立inverse storage graph已保留source fence/drain/absence/removed/retired
和consumer全逆序记录，严格核对source先写drain、consumer先写absence的顺序及完整
allocator退休proof。源目录删除中途、allocator回复丢失的合法状态分别保留；旧host与
forward图按五个字段存在性拒绝，伪旧schema不能绕过。当前定向普通测试通过，完整
组合检查进行中，尚未独立peer或复制WIP。Store/launch全引用观察仍是另一只读组件，
不会由图的checksum自动取得drain权；当前旧已删除pair的历史仍保守Unknown，后续必须
实现有原件依据的终态回收后，才能覆盖顺序Attempts和最终生产删除。

后续接线审计额外确认：`CLONE_NEWNS` 会在rootfs ACK之前复制当时宿主挂载图，
不能只登记本Attempt的rootfs ACK就声称quota引用已排空。现有init身份、clone intent、
namespace receipt及严格退出/cgroup清理证据应优先复用；生产scope开放前仍需闭合
这个早期引用窗口。只读分析保存于storage-policy任务的rootfs-audit文档。

选择沿既有launch intent登记完整继承集合的路线A；整体获取门还须覆盖namespace只读
open/dup、Workspace pin/helper和源FD借用。keeper只登记实际相关scope，不能因为共享
hostNS就保守锁住全部overlays到Sandbox结束。先持久fence再核对排空，仍有其他Attempt
引用则明确pending，不停止其他Attempt、不持全局锁等待。helper恢复/关闭失败不能靠
"线程将退出"立即减引用；旧daemon实例的未决引用也不能凭重开抹除。旧host-only scope
仍不授权rootfs导出，后续runtime scope与版本必须单独定义、实现和验收。
精确入口及闭包前提见 `storage-policy-20260928/evidence/acquisition-gate-audit.md`，
SHA256 `1d199c7f89b3c0d466b4d7b5d1ced590b1b72fa6396fc06303ee179a96361153`。

首次在主树运行 `go test ./...` 退出 1：持久状态测试拒绝祖先目录
`/home/steven/Documents` 的 `0775` 权限。这是已有环境不满足安全目录契约；
不改变用户目录权限，也不放宽生产检查，改在专用工作目录验证。
KVM、固定资产和旧证据可访问；新的特权测试仍须独立候选、新一次性 VM 和 preflight。

M5 尚缺 quota 生产链、交互/PTY、LSM 与剩余资源约束、真实 crash/reboot 和长期
stress/同候选组合验收。完成这些门后再进入 M6 重复基线、profiling、受控优化和发布
基线，不能将旧分项证据或普通测试耗时转记为完整 M5/M6 通过。

## 2026-09-27 最新暂停交接（下次从这里继续）

用户要求整理进度与 TODO，之后再继续。**整体目标：Paused；M5：In progress；
M6：Not started。** 实现与审查子任务均已停止，无运行中的测试；本次整理只更新
交接文档与 WIP 清单，不继续实现、冻结候选或启动验证。以下为最新状态，下方均为历史记录。

### 已完成与当前代码位置

- M5 已有受限执行安全、private devpts、日志完成、Workspace、同 boot 监督重连、
  输出配额与执行时限等分项验收；各结论仅属于原 revision/场景，尚缺同一最终候选
  的完整组合验收。M6 未建立可重复性能基线，没有性能优化结论。
- 最近完成整仓普通验证的候选仍为 **c3 `8d302fb28546081e417769bc82d630915cea6fc5`**，
  位于 `/home/steven/m5q/c3`；[原始验证与源码包](/home/steven/m5q/storage-overlay-20260927/README.md)。
- 最新增量在 `/home/steven/m5w/storage-20260908`，分支
  `codex/m5-storage-quota-20260908`，原 HEAD `9fb7244`。相对 c3 有 **42 个改变路径，
  其中 40 个 Go 文件**；当前 882 个源码文件的 SHA256 清单已保存。
  **c4 尚未冻结，当前 WIP 不等于已通过整仓验收的候选。**
- 主树仍为 `/home/steven/Documents/mydocker`、`mydocker-2.0`、`1531ed4`；没有覆盖
  独立存储工作树或修改原索引，没有提交本轮 WIP、推送、发布 tag 或创建集群分支。
- [最新 WIP 交接与证据索引](/home/steven/m5q/storage-admission-20260927/README.md)。

| 最新增量（相对存储工作树） | 已落盘行为与边界 |
| --- | --- |
| `internal/storagequota/overlay_preparation*` | 准备、取消与 absence 共享契约；绑定实际 consumer/session 和同一 boot，不补造 Intent 或 target 身份 |
| `internal/mount/quota_preparation*`、`quota_state.go` 等 | Reference 前持久准备票据与必需 phase head；初始化未完成即封锁 manager；admitted 可按原件取消，creating 缺 birth 仍 Unknown |
| `internal/snapshot/quota_overlay_preparation*` 等 | 先准备票据后 Reference；响应丢失重试、取消终态和空目录逆序清理；完整 Intent 分流旧 Release；inventory 5、控制文件上限 15、新取消删除证据 2 |
| `internal/provider/overlay_cancel*`、`internal/engine/overlay_rollback*` 等 | 四项 receipt 的 pending Overlay 回滚门；同一 Store View 核验原操作/原因/CreateBinding；实际取消后才释放 Snapshot 与更早依赖 |
| `internal/filesystem/overlay_cancel_linux*`、`internal/mount/target_spec.go` | legacy mount 取消及原 spec 精确核对；卸载后残留 intent 仍拒绝错来源；完全 absent 支持 Snapshot 删除后的重试。最后这一增量只完成定向测试 |
| `docs/features/storage-quotas.md`、`image-filesystem.md` | 同步状态、接口、版本及恢复语义；quota 生产接线仍未完成 |

关键设计：后续记录缺席不能证明从未创建；旧无票 Reference 不自动升级；新取消仅删除
已验证的空目录，晚到 payload 必须保留并报错；FD 全部关闭且配额使用归零后才 Retire。
每 target 的旧记录预留 8、新协议预留 12；全部新协议 target 的容量上限为 5461，
不具备历史回收/轮换能力。

### 最新验证范围（暂停整理没有重跑）

| 命令/检查 | 退出码与结果分类 | 适用边界 |
| --- | --- | --- |
| `go test -count=1 ./internal/storagequota` | 0，普通正确性 | 包含最终同 boot 加严；此前跨 boot 回归修前 exit 1 已保留 |
| `go test -race -count=1 ./internal/storagequota`；`go vet ./internal/storagequota` | 0，Race/静态检查 | 最后同 boot 加严前版本，最终整仓门待补 |
| `go test -count=1 ./internal/mount`；对应 `-race`；`go vet ./internal/mount` | 均 0，普通/Race/静态 | quota preparation 最终版本；不覆盖后来新增 `target_spec.go` 的整包验证 |
| `go test -count=1 ./internal/snapshot`；对应 `-race` | 均 0，普通/Race | 最后局部 binding 加严前的整包版本 |
| `go test -race ./internal/snapshot -run 'TestQuotaPreparation\|TestReferenceDerivation' -count=1` | 0，最终代码定向 Race | 包含最后 binding 加严；最终 snapshot vet、格式与 diff 检查也为 0 |
| provider/engine 的整包普通、Race、vet | 均 0 | 四 receipt 回滚切片，不能视为最终全仓结果 |
| `go test -count=1 ./internal/filesystem -run '^TestCancelOverlayMount'` | 0，最后改动定向正确性 | 原 spec 一致、错来源保留原件、未知 target 拒绝；尚缺最终整包/Race/vet |
| 独立 mount 反例与定向 Race | 0，开发期复验 | 26 个顶层测试、45 个子例；不同于尚未建立的 c4 同候选复验 |

修前的跨 boot 票据、初始化失败仍能继续准入、legacy 错来源取消等反例已保留。
Snapshot 晚到 payload 不再经过递归删除。最终组合仍可能发现问题，不把分项通过
外推为当前全仓通过。历史未改动的 `internal/engine/engine.go` 格式差异保留。

未运行：本轮最终整仓普通/Race/vet/build、rootful-tag 空集编译、同候选独立复验；
因用户暂停且最后增量尚未收拢。也没有新特权/native、真实 OS crash/reboot、长期
stress、benchmark 或 profiling；生产接线未完成，普通开发主机不运行特权实验。
旧 `752a1c9` 的 KVM 原语结果不转记到最新 WIP。

### 后续 TODO（执行顺序）

1. **先收拢最后的 legacy spec 加严。** 检查 `target_spec.go` 与 filesystem 取消路径；
   补 unknown、foreign、原件替换、Clone、关闭后调用测试，并跑最终相关整包/Race/vet。
2. **冻结并验证 c4。** 对照本次 WIP 清单，保留原 HEAD/索引；在独立干净 clone
   冻结后跑整仓 `go test -count=1 ./...`、`go test -race -count=1 ./...`、`go vet ./...`、
   rootful-tag 空集编译与 vet、`go mod verify`、程序 build、diff/gofmt/函数注释检查。
   同一候选独立复验，封存 bundle、命令原始输出和校验清单。
3. **完成 quota 生产链路。** filesystem 按实际库存分流：pre-arm 准备取消、已有
   arm/live/fence 的旧 Release、完全没有 admission/reference 的联合库存清理。
   联合 engine/state CreateBinding 与 rollback/delete、allocator、Snapshot、mount 原件
   及 daemon 启动恢复；不能把已接通的 legacy cancellation 当成 quota 生产闭环。
4. **完整存储策略与原生验收。** Sandbox raw/resolved policy、Workspace quota、
   bundle/config/rootfs ACK、shim guard 和版本/迁移语义；随后在新专属一次性 VM
   preflight 后验收真实 OverlayFS copy-up、bytes/inodes EDQUOT、防绕过、重试、归零。
5. **补齐其余 M5。** Executor pipe/PTY、stdin/EOF、resize、signal、reconnect/cancel；
   LSM、I/O/FD 约束与 hostile workload；daemon/supervisor/workload crash、reboot、
   cross-boot、故障矩阵、长期 stress/资源增长。
6. **M5 最终组合验收。** 保留用户改动整合各工作树，在同一最终候选完成普通门和
   Agent 组合门，满足路线图后才更新 M5 状态。
7. **然后进入 M6。** 固定 commit/环境/build/workload/设置，建立可复现基线和波动；
   profiling 解释实测瓶颈，单项受控优化，同条件复测并保留原始数据，再形成发布基线。

下次直接从 TODO 1 继续，不从旧历史段落重新设计，也不自动跳到 M6。

## 2026-09-27 再次续接记录（已暂停）

用户曾恢复持续目标；该次实现现已按上方最新请求暂停。
M5 仍 In progress，M6 仍 Not started。以 `8d302fb` 为已验证基线继续修改
`/home/steven/m5w/storage-20260908`，不覆盖主树、不修改原索引或远程。

本轮实现方向：无目标副作用的 mount preparation 先于 Snapshot Reference 持久化；
新记录通过必需的正向 phase head 区分 admitted、creating、canceling、canceled。
首次取消必须消费实际 admitted 原件，不能凭后续记录缺席判断未开始；creating 缺
target birth 仍为 Unknown。Snapshot 记录 preparation 后才写 Reference；旧无票
Reference 不隐式升级。取消要覆盖票已落盘但 Snapshot 尚未保存票或 Reference 的
响应丢失窗口，完整原 Intent 另行只读找回并走现有 Release。

同步接入 engine 的四项 receipt pending Overlay 回滚门：从同一 Store View 读取
原操作、回滚原因、CreateBinding 和 receipt，实际取消成功后才允许删除 Snapshot
及更早依赖。无合成 receipt，不改变历史 rollback proof 的既有 schema。

当前变更尚在实现与验证；`8d302fb` 的通过结果不自动覆盖本轮新增状态机。
本轮没有运行新特权、OS crash/reboot、压力或性能测试。

## 2026-09-27 前次暂停交接（历史检查点 c3）

用户要求整理进度与后续 TODO，之后再继续。**整体目标：Paused；M5：In progress；
M6：Not started。** 本节取代下方历史记录中的“当前 WIP”“下一小步”；下方原记录
保留作为证据索引。暂停整理只补文档和证据目录，不继续实现或启动新测试。
实现与独立复验子任务均已完成，无仍在执行的子任务。

### 当前成果与存放位置

- 已有分项验收包括 restricted-v1、private devpts、日志完成、Workspace source/
  attachment、同 boot 监督重连、输出配额和执行时限；结论仅适用于各原 revision
  和场景，同 boot 重开不能代替 OS crash/reboot，也尚无同一最终候选的组合门。
- 主开发树已有 quota logs discovery 与 `events.watch` 的普通验证。
  存储原语候选 `752a1c9` 曾通过专属一次性 KVM 中的真实 bytes/inodes EDQUOT 和
  storage guard 原语验收；这些旧原生结果不转记到最新候选。
- 本轮将 `767d071` 之后的存储 WIP 收拢为干净候选
  **`8d302fb28546081e417769bc82d630915cea6fc5`**，本地 clone
  `/home/steven/m5q/c3`，分支 `codex/m5-storage-overlay-20260927`。
  864 个源文件已比对；相对 c2 修改 35 个文件，其中 33 个 Go 文件。
  [源码包、原始结果和边界说明](/home/steven/m5q/storage-overlay-20260927/README.md)。
- 实现工作树仍为 `/home/steven/m5w/storage-20260908`，分支
  `codex/m5-storage-quota-20260908`、原 HEAD `9fb7244`；原 HEAD、索引及既有改动保留。
  主树仍为 `/home/steven/Documents/mydocker`、`mydocker-2.0`、`1531ed4`，没有整体
  覆盖独立存储代码。新候选提交只在本地验收 clone 中；没有 push、发布 tag 或集群分支。

### 本轮已完成的存储增量

| 路径（相对存储工作树） | 已完成行为 |
| --- | --- |
| `internal/storagequota/overlay_protocol*` | host-only 共享协议和调用期间借用的源 FD；路径重叠、GID、inode/mount ID 别名拒绝；纯 checksum 不作为资源授权 |
| `internal/mount/quota_*`、`manager.go` | Prepare/Mount/只读 RecoverMounted/Release/InspectAbsence；原 root 锁、完整库存校验、持久 dispatch、非 lazy 卸载、重试及原件保护 |
| `internal/snapshot/quota_overlay*` | 原件核验、同步 FD loan、arm/live、永久释放 fence、payload 逆序删除、所有数据 FD 关闭后 Retire/零使用量核验 |
| `internal/snapshot/quota_pending_cancel*` 及库存/恢复代码 | 无 OverlayReference 的 schema-3 pending Snapshot 取消；inventory schema 4、控制文件上限 14；旧 schema 保留各自恢复语义 |
| `docs/features/storage-quotas.md`、`image-filesystem.md` | 同步 API、状态、FD 所有权、恢复和 host-only 范围；不授予 bundle/rootfs/workload 执行权 |

已覆盖 mounted 响应丢失、释放 busy/absence 响应丢失、FD 关闭错误及漂移、未知库存、
取消各原始窗口等反例。mount syscall 前必须持久 dispatch；派发后缺 mounted 原件
保持 Unknown，不重挂、不按路径接管或 Retire。首次 never-mounted 证明需要原 live
prepare session；重开后缺 dispatch 不证明从未派发。每个 mount target 保留最多八份
原记录，8192 个 target 是硬生命周期上限，尚无回收/轮换能力。

### 已运行验证与范围

以下均来自暂停前的**同一干净候选 `8d302fb`**，不是本次整理重新运行的结果：

| 命令 | 分类 | 退出码 |
| --- | --- | --- |
| `go test -count=1 ./...` | 普通正确性 / 注入故障 | 0 |
| `go test -race -count=1 ./...` | Race | 0 |
| `go vet ./...` | 静态检查 | 0 |
| `go test -tags=mydocker_rootful -run '^$' ./...` | 实际 rootful tag，仅编译，不执行特权测试体 | 0 |
| `go vet -tags=mydocker_rootful ./...` | Tagged 静态检查 | 0 |
| `go mod verify` | 依赖完整性 | 0 |
| `go build ./cmd/... ./evaluation/cmd/...` | 程序构建 | 0 |
| `git diff --check HEAD^ HEAD` | 补丁空白 | 0 |

33 个变更 Go 文件 gofmt 检查通过；283 个具名函数注释检查通过。独立副本 `/home/steven/m5q/p3`
保留候选全部 864 个 tracked 文件，仅增加三个测试文件；三个复验命令 exit 0，
10 个顶层测试和 22 个子测试 PASS，无 fail/skip。源码一致性、原树 HEAD/索引保留、
测试 JSON 与 bundle 校验均通过，见证据中的 `evidence/verification.json`。

没有新的特权/native 测试、完整生产 quota workload、OS crash/reboot、长期 stress、
benchmark 或 profiling：生产接线仍未完成，且当前已暂停；普通主机不运行特权实验。
历史反例的修前 exit 1 与夹具错误保留并区分记录，最终候选上述门没有失败。
未修改的 `internal/engine/engine.go` 历史格式差异仍在，不用它冒充本轮格式回归。

### 后续 TODO（按顺序，不在本次暂停整理中执行）

1. **关闭 pre-Intent 失败窗口。** Snapshot Reference 已持久、但 mount Prepare 尚未
   形成完整原 Intent/target birth 时，现有 Release 无法构造完整请求。特别是 mkdir
   成功但出生原件未落盘时必须保留 Unknown；不能补造身份或凭路径不存在猜测安全。
   设计并验证与真实 consumer session、持久 prepare 和 engine rollback 绑定的取消
   证明，或调整持久顺序。`CancelPublishableQuota` 继续拒绝已有 Reference；不能
   宣称所有四项 receipt 的 pending Overlay 取消已闭合。
2. **接通生产创建、回滚、删除与启动恢复。** 联合 engine/state 的独立 CreateBinding/
   receipt、filesystem、quota allocator、Snapshot 库存及真实 mount consumer 原件；
   Snapshot 库存本身不能证明 consumer 已释放。daemon 独占 manager 和完整恢复图
   必须与实际副作用顺序一致。
3. **补齐完整存储策略。** raw/resolved Sandbox storage policy、Workspace quota、
   bundle/config/rootfs ACK、shim storage guard；集成时定义 schema version、migration
   和 legacy nil 行为。当前 wrapper16/payload15、bundle/config6，不预占虚假版本。
4. **在新专属一次性 VM 中验收真实配额 workload。** 明确 preflight 后验证 OverlayFS
   copy-up、upper/work 与 Workspace bytes/inodes EDQUOT、防绕过、重试、清理归零。
   旧候选的原生原语通过不能代替该生产组合门。
5. **补齐其余 M5 功能与安全。** Executor pipe/PTY、stdin/EOF、resize、signal、
   reconnect/cancel，LSM 边界、I/O/FD/资源约束及 hostile-workload 验证。
6. **关闭 M5 可靠性与同候选组合门。** daemon/supervisor/workload OS crash、reboot/
   cross-boot recovery、故障矩阵、长期 stress/资源增长；保留用户改动整合独立工作树，
   在同一最终候选重跑普通门与完整 Agent 组合验收。
7. **M5 完成后再进入 M6。** 固定 commit、环境、build、workload 和设置，建立可复现
   性能基线与波动范围；profiling 定位实测瓶颈，单项受控优化，同条件复测并保留原始
   数据，最后形成发布基线。目前没有性能改进数字或 Measured 声明。

下次从 TODO 1 开始，先核对存储工作树与 c3，沿用已有通过的证据，不重建或覆盖原树。

## 2026-09-26 暂停交接

用户要求整理进度与后续 TODO，之后再继续；当前已停止实现和新验证。
本节是下一次续接入口，下方“续接”“下一小步”等文字保留为历史记录。
**M5：In progress；M6：Not started；整体目标：Paused。** 不宣称完整 M5 已验收，
没有性能结论、发布 baseline tag 或远程推送。

### 已完成到哪里

- 已有分项验收包括受限非 root 安全、private devpts、日志完成、Workspace source/
  attachment、同 boot supervisor 实例重开、输出配额和执行时限。各项仅覆盖原记录的
  revision 与场景；同 boot 实例重开不等于 OS crash/reboot，仍缺同一最终候选的组合门。
- 主开发树本轮补齐 quota logs discovery 与 `events.watch` revision 1，普通测试、
  race、静态检查、build 和实际 rootful tag 的空集编译通过；详见下方续接记录。
- 存储候选 `752a1c9f18e2ff051425b23399b7b1e6ee7b2974` 已完成 Snapshot schema 3
  发布、专属一次性 KVM 中真实 bytes/inodes EDQUOT 与 storage guard 原语验证。
  两个顶层、四个子场景全部 PASS，无 skip/fail；不代表完整生产 quota workload。
  证据：`/home/steven/m5q/storage-native-20260926/README.md`。
- **最近完整通过普通验证的检查点**为
  `767d07139eebab00a7fb2de95aa18ce1acf1c732`，独立干净 clone `/home/steven/m5q/c2`。
  已完成 Overlay 获取前的原操作/CreateBinding/四项 receipt 校验，以及 Snapshot
  单一 consumer/target 不可变预留。修复错误阶段可能再次授权挂载的问题并保留回归。
  证据：`/home/steven/m5q/storage-reference-20260926/README.md`。
  该预留尚不授予挂载、FD 借用或清理权；旧候选的原生结果不能转记到本候选。

### 当前未完成代码（超出 767d071，不是通过验证的候选）

代码保留在 `/home/steven/m5w/storage-20260908`，分支
`codex/m5-storage-quota-20260908`，原 HEAD `9fb7244`。本段相对最近已验证检查点
涉及以下八个路径；不要把当前 dirty tree 当作 `/home/steven/m5q/c2`：

| 文件（相对存储工作树） | 已写内容与缺口 |
| --- | --- |
| `internal/mount/manager.go` | legacy manager 原 root FD 生命周期 SH 锁与 quota marker 拒绝 |
| `internal/mount/quota_gate.go` | quota EX / legacy SH 的互斥入口 |
| `internal/mount/quota_journal.go` | 新 quota 持久记录辅助代码 |
| `internal/mount/quota_manager.go` | 初始化/既有打开、Consumer、Close 与原件校验骨架；实际挂载/释放状态机未实现 |
| `internal/mount/quota_native.go` | boot、mount namespace、普通/unique mount ID 与原 FD 身份读回；最新版本未格式化或编译 |
| `internal/storagequota/overlay_protocol.go` | host-only 的 consumer/binding/intent/arm/mounted/fence/absence 纯值草案，尚未连接实际调用方 |
| `internal/storagequota/published_cleanup_linux_amd64.go` | 只读观察已发布目录清理前缀，允许原 upper/work 含 payload，不执行删除或 Retire |
| `internal/storagequota/published_cleanup_linux_amd64_test.go` | 上述观察器的原身份、前缀、漂移与关闭错误反例 |

最新 WIP 的已运行检查边界：

- 较早 gate/journal/legacy manager 版本：`gofmt`、
  `go test -count=1 ./internal/mount` exit 0；此后新增的 native/manager 文件未验证，
  因而不能外推为当前 mount 包通过。
- 共享协议：`gofmt`、`go test ./internal/storagequota -run '^$'` exit 0，
  **仅编译，没有执行协议测试**。
- 已发布清理观察器：`go test -count=1 ./internal/storagequota -run '^TestPublishedCleanup'`、
  对应 `-race` 命令和 `go vet ./internal/storagequota` 均 exit 0；仅为该局部切片。
- 暂停时尚未对这八个路径的最终组合运行全仓测试/编译、独立 review 或新原生套件。
  两个实现子任务均已停止，无仍持有的后台进程或 exec session；上一轮 native VM 已正常停止。

### 后续 TODO（按顺序）

1. **先收拢当前 WIP。** 核对上述八个文件与 `c2` 的差异，完成格式与编译修复，
   独立审查共享协议，再补 ordinary/fault/race 测试。确定调用期间借用的
   `HostOverlaySources`（paths、parent/upper/work/lower FD 与 Verify 回调）和真实
   ConsumerObserver；不能仅凭 checksum 接受调用方自述。FD 不持久化、不导出给 workload。
2. **打通 quota host-only 挂载及清理闭环。** 完成 Prepare/InspectIntent/Mount/
   InspectMounted/Release/InspectAbsence、target 原出生记录、单次 dispatch、mounted
   checkpoint；Snapshot 接入 FD loan、arm/live、cleanup fence/released、payload
   removal、FD 全部关闭后的 zero usage/Retire/tombstone。补 schema 3 pending Snapshot
   取消与仅四项 receipt 的 pending Overlay 取消，并同步 control 文件数量、白名单和
   inventory/recovery 版本。mount/snapshot 不互相导入，由 filesystem 连接独立原件。
3. **接入生产调用链。** 完成 daemon 独占 manager 与启动恢复图、raw/resolved storage
   policy、Workspace quota、snapshot/mount/bundle/config/rootfs acknowledgment 和 shim
   storage guard；明确 schema version、migration 与 legacy nil 语义。当前 wrapper16/
   payload15、bundle/config6；真正集成时再分配所需的新版本。
4. **完成真实配额 workload 验收。** 先做明确 preflight，再在新专属一次性 VM 中验证
   OverlayFS copy-up、upper/work 与 Workspace bytes/inodes EDQUOT、防绕过、重试、
   清理和归零；不得在普通开发主机运行 mount/namespace/cgroup 特权实验。
5. **补齐其余 M5 能力。** Executor pipe/PTY、stdin/EOF、resize、signal、reconnect/
   cancel；LSM 执行边界、I/O/FD/资源限制与 hostile-workload 安全验证。
6. **关闭 M5 可靠性与组合门。** daemon/supervisor/workload 的 OS crash、reboot/
   cross-boot recovery、故障矩阵、长期 stress/资源增长；在保留用户已有改动的前提下
   整合独立工作树，最终在同一候选完成全部普通门与 Agent 组合验收。
7. **M5 完成后进入 M6。** 固定 commit/机器/build/workload/设置，建立可复现性能基线
   和波动范围；profiling 解释实测瓶颈，只做一项受控优化，再按同条件可比复测并封存
   原始结果，最后形成发布基线 tag。现在没有可报告的性能改进数字。

续接时保留的关键约束：原 root 锁先于任何创建/同步，legacy SH 与 quota EX 不能
升级锁或绕开永久 marker；quota 根若存在 shared/master propagation，应拒绝，不能
悄悄修改传播属性。`unpack.Chain.RootFS` 已是完整 materialized chain，仅用一个 lower；
原 Chain 摘要与 FD 身份必须跨重试保留，调用期间仍需阻止 image 生命周期并发修改。
mount syscall 前持久 dispatch；已尝试 syscall 却缺 mounted checkpoint 必须保持
Unknown，不得按同路径重挂、接管或 Retire。释放使用原 checkpoint、持久 unmount
intent、正常非 lazy 卸载和实际 absence 证据；缺记录不自动视为未挂载。host-only
scope 不授予 bundle、namespace copy、rootfs source 或 workload 执行权限。

### 已验证候选的命令与未运行范围

`767d071` 的以下八项均 exit 0：`go test -count=1 ./...`（ordinary/fault）、
`go test -race -count=1 ./...`（race）、`go vet ./...`（static）、
`go test -tags=mydocker_rootful -run '^$' ./...`（仅编译）、
`go vet -tags=mydocker_rootful ./...`（tagged static）、`go mod verify`（依赖完整性）、
`go build ./cmd/... ./evaluation/cmd/...`（build）、`git diff --check HEAD^ HEAD`
（补丁空白）。52 个变更 Go 文件 gofmt 通过。原阶段漏洞反例的 exit 1 是刻意保留的
修前失败，修后测试 exit 0；未修改的 `internal/engine/engine.go` 历史格式差异仍在。

新特权套件、完整 quota workload、OS crash/reboot、长期 stress、benchmark/profiling
均未对最新候选/WIP 执行：生产挂载链尚未完成，且用户已暂停。先前错误 tag 已改用
真实 `mydocker_rootful` 补查；目录权限/UDS 长路径/准备阶段等历史失败详见原记录，
未通过放宽生产规则或改写失败材料处理。主树仍为 `mydocker-2.0` / `1531ed4`，
两个原工作树及索引保留；本次暂停整理仅更新本计划，不自动开始下一项实现。
交接文档为未跟踪文件，`git diff --no-index --check /dev/null
docs/agent-execution-readiness-plan.md` 返回 1 且无空白诊断，按存在文件差异记录，
不计作实现验证失败；另行检查文档行尾空白和末尾换行。

## 2026-09-26 续接

M5 保持 **In progress**，M6 保持 **Not started**。执行时限的分项正式门已在
`db5c7c8` 完成；下方 2026-09-08 恢复记录中的“当前推进执行时限”是历史进度。
原开发树仍为 `mydocker-2.0` / `1531ed4`，既有工作区和索引保留，不推送或派生集群分支。

本次续接两项已有计划：

- 主开发树补齐实际依赖驱动的 `logs.quota.page` / `logs.quota.completion` discovery，
  并增加 `events.watch` revision 1 的有界只读事件查询。复用持久游标及 retention；
  取消只结束观察，空页不是 EOF，过期游标显式失败，不新增持久 schema。
- 存储配额独立树 `/home/steven/m5w/storage-20260908` 的最新 HEAD 为 `9fb7244`，
  另有未提交的初始化/恢复交接增量（wrapper16，业务 payload 仍为15）。续接修正
  daemon/lifecycle 的旧版本测试夹具，保留历史迁移、原件保护和业务反例断言；
  不把该树未经内核验收的整套代码直接覆盖到主开发树。

本轮普通验证已完成：两棵代码的 `go test -count=1 ./...`、
`go test -race -count=1 ./...`、`go mod verify`、
`go build ./cmd/... ./evaluation/cmd/...`、`go vet ./...`、
`go test -tags rootful_integration -run '^$' ./...` 与
`go vet -tags rootful_integration ./...` 均 exit 0；gofmt 和 diff check 通过。
后续核对发现 `rootful_integration` 不是本仓库实际 tag，因此上述两条只检查了普通
文件，不能算 rootful 编译门。已在同一主树私有副本补跑实际
`go test -tags=mydocker_rootful -run '^$' ./...` 与
`go vet -tags=mydocker_rootful ./...`，均 exit 0；日志独立保存在
`/home/steven/m5q/storage-native-20260926/evidence/host/main-real-tag-*`，未改旧证据。
主树使用 `/home/steven/m5w/v-7p7nob_n` 私有短路径副本，626 个 Go/module 文件与
开发树逐字节一致。静态检查在同代码的首个私有副本完成；未对两个分支的组合做验收。

修前历史夹具失败、主开发目录上层 `Documents` 为 `0775` 导致的状态目录拒绝，以及
首个私有副本路径过长导致的既有 UDS 测试失败均保留。一次主树检查与未完成的编辑
重叠，其临时编译失败不当作干净基线。没有修改宿主权限、放宽生产检查或删除反例。
证据、命令退出状态和源文件清单保存于
`/home/steven/m5w/resume-evidence-20260926`。这是普通 correctness/race/static 与
compile-only 记录，未运行特权测试体、故障 VM、压力、benchmark 或 profiling，
没有新的 Verified revision、Measured 声明或发布 tag。

后续仍需完成存储配额生产链路及完整 workload 的 EDQUOT 验收、Executor 交互与 LSM、安全
组合、OS crash/reboot、故障和长期压力，并在同一最终候选上通过 Agent 组合门。
只有此后进入 M6 的可复现基线、profiling、单项受控优化与可比复测。事件 watch 和
启动测试通过不缩小这些门，也不产生性能或生产可用声明。

### 同日后续：Snapshot 发布与原生存储原语

独立存储工作树新增从首次创建选择的 Snapshot intent schema 3：原目录准备、发布
intent 耐久后 chmod/rename、无路径 publication 查询与只读恢复库存。schema 2
保持私有取消语义，禁止升级；旧 Get/Mounts/Remove 拒绝新的 publication。组合观察
绑定原 parent 出生事实与全部 quota 标签；独立反例修复了最终 Close 标签漂移和
rename 后权限回退时过早写入完成记录的问题。顺序内核读取仍不是原子快照。

832 个源文件冻结为独立候选 `752a1c9f18e2ff051425b23399b7b1e6ee7b2974`，clone 在
`/home/steven/m5q/c1`，源分支/HEAD/索引保留。该候选全仓 test/race/vet/build、模块
校验、实际 `mydocker_rootful` tag 空集编译/vet、diff check 均 exit 0；变更 Go 文件
gofmt 通过，未改动的 engine.go 历史格式差异独立记录。

在绑定本轮 DMI/boot 的专属 KVM 与整盘 ext4 project quota 中，两套原生测试均
exit 0：真实非 root upper/work 共享 bytes/inodes EDQUOT、open-unlinked 计账、
删除/关闭后 zero usage、原 ID 退休与同 boot 重开；真实 storage guard 双 filter
安装/精确读回、12 种 ioctl command/高位别名拒绝及普通文件写入。四个子测试和
两个顶层均 PASS，无 skip/fail，独立 host 原件 checker、正常停机和 child disk 检查
均 exit 0。完整证据见 `/home/steven/m5q/storage-native-20260926/README.md`。
准备阶段错误及修复、旧 tag 错误和独立评审实验均保留，未运行宿主特权实验。

这关闭了原生内核原语缺乏实际证据的缺口，仍未关闭生产配额链路：下一步是持久
mount 引用/FD 借用、真实 OverlayFS 消费和已发布清理，再接 daemon/Workspace/
shim 与跨 boot 恢复。主开发树暂未被独立存储树整体覆盖。M5 继续 In progress，
M6 继续 Not started；没有性能结论、发布 tag 或远程推送。

### 同日续接：Overlay 获取来源与单一 consumer 预留

独立存储树在实际 `EnsureOverlayMount` 前新增单次 Store View 校验，传递完整
Sandbox/image/CreateBinding 与原 Snapshot receipt。原 create 必须仍为 running，
处于 snapshot_prepare 或 overlay_mount，且保留恰好四项有序 pending receipts。
重算 binding、独立持久 binding 与调用方不可变 pair 相互一致；旧请求、缺 binding、
rollback、receipt 漂移和错误阶段在 provider 调用前拒绝。已完成 create 的 noop
不重新获取。FileStore 重开保留原绑定，不修改其 schema 或既有清理 wire。

独立反例证明真实 Store 能持久化 persist_result 与四项 receipt 的组合，原先仅
排除 rollback 的逻辑会再次授权挂载。该失败已修复并成为永久回归测试；新夹具在完整
provider 返回后丢失响应，另保留真实第五项 receipt commit 失败，不伪造半成品 receipt。

Snapshot schema 3 publication 另新增 `ReserveQuotaOverlayReference` 和只读 inspect，
只向原控制目录写一份不可变 `quota-overlay-reference.json`，保持八文件上限。
它绑定完整 publication 和一个 consumer/target；精确重放保留原件，携带 Expected
的重试遇到原件丢失不补造。含此记录的库存使用 schema 3，历史 private-only=1、
publication-only=2，混合条目不降级。该预留没有 resolved spec/image、mount、FD loan、
arm/live、释放或执行权限；特权离线回滚全部独立锚不在 checksum 的检测保证内。

841 个文件已冻结为 `767d07139eebab00a7fb2de95aa18ce1acf1c732`，私有 clone 为
`/home/steven/m5q/c2`。同一干净候选的全仓普通/race 测试、vet、build、依赖校验、
实际 mydocker_rootful 空集编译/vet、diff check 全部 exit 0；52 个变更 Go 文件
gofmt 检查通过，未改动的 engine.go 历史格式差异继续保留。
独立 peer 验证保留原阶段漏洞的预期失败 exit 1，修后阶段拒绝、旧负向测试到达底层
证据检查、引用故障/race/未激活句柄拒绝均 exit 0。包括真实 journal 的混合库存
排序、并发预留、响应丢失、重开、部分记录、Expected 复制及 Close/观察漂移检查。

证据已在 `/home/steven/m5q/storage-reference-20260926/README.md` 只读封存；独立
checker 重算 841 源文件和全部检查结果。summary SHA-256 为
`02d36ceba6cd4e25d187bf1a532887bf35821716032f7dd456bc97df8deaf40f`，69 文件 manifest
SHA-256 为 `1fae524f042dc1838b2ff5092e228311544b8e441f7e6db7ef91825817c605db`。
本候选未运行新特权测试体、OS crash/reboot、长期 stress、benchmark 或 profiling；
`752a1c9` 的原生结果仍只属于该旧候选，不冒充本次完整 quota mount 验收。

下一小步仍沿存储主线：固定独立 mount consumer/原 target 出生与跨进程独占权，
接通 Snapshot FD loan、quota 专属 mount intent/原挂载身份，再实现 release、无
receipt 挂载取消与已发布目录清理。只存在 armed 而缺 mounted checkpoint 的未知
syscall 窗口必须保留，不能按同路径重挂或 Retire。此后才把原件 join 接入
daemon/Workspace/bundle/shim 并进行真实 OverlayFS 及完整 workload 验收。
M5 仍 In progress，M6 仍 Not started，两个原开发分支及索引均保留，未推送。

## 2026-09-08 恢复执行

用户已明确恢复目标，并将最终验收范围指定到 M6。下面的 2026-09-07 暂停交接作为
历史记录保留，其暂停及“不自动开始 M6”约束已被本次继续指令取代；M6 必须等 M5
正确性和可靠性门闭合后再进行，不能提前用单样本或局部通过宣称完成。

日志完成、Workspace 挂载、同 boot 监督重连与单 Attempt 输出配额的窄范围正式门
已完成。当前推进 Attempt 执行时限，随后继续交互、磁盘/inode/I/O、安全和故障/恢复门。
最终在同一候选上完成 Agent 组合验收，再建立
M6 可复现基线、解释实测瓶颈、进行一项受控优化和可比复测，完成发布基线 tag。
原开发分支与索引保留，不推送远程，不派生集群分支。

### 恢复后的验证记录

- Reconnect R2 在同一候选 `fd7808fd0460d64d89dd7fb328a8e3d9f491030a` 的新 KVM
  通过两个顺序 Attempt 的原身份重连、自然退出 23、原日志保留与最终清理；十项
  普通门、suite/cleanup、独立 host gate、正常停机和封存均 exit 0，无 fail/skip。
  run `m5r-r2-fd7808f-20260908t074344z`；summary SHA256
  `e715e8c3e64a7d4319f634b848c53731b58cbed49c97b5ccdd391529494ebc5b`，manifest
  SHA256 `4e0a9f1cf07c778b2d3983b5e5e615b4719d7ea311c45dd7e7646345a7f23f7e`。
  另行重算两份 manifest 共 269 项通过，全部路径只读，实时 runner 已停止 exit 0。
  指定范围仅为同一测试进程内的 daemon 实例重开，非 OS crash/reboot；原件缺失的
  三项独立重算限制见[正式记录](../integration/rootful/README.md#m5-supervisor-reconnect-2026-09-08-正式验收记录)。
  14 个已审文件已按验证候选逐字节接回原开发树，接回前检查匹配原父 revision；
  其余 536 个原文件、HEAD、分支和索引保持原样，随后只更新本次正式文档。
- Reconnect R1 候选 `fd7808fd0460d64d89dd7fb328a8e3d9f491030a`（含 Workspace
  R6 代码与后续正式文档）完成十项普通门，新 KVM 的两个自然退出重连场景及 guest
  cleanup 均 exit 0。run `m5r-r1-fd7808f-20260908t071823z` 的 host60 exit 1：
  冻结 checker 错误读取 `a-natural.json`，真实等待 helper 追加 `-wait`，实际原件为
  `a-natural-wait.json` / `b-natural-wait.json`。VM 正常停机 exit 0，269 个文件以
  `host_gate_rejected` 只读封存；failure summary SHA256 为
  `18f0aacb2bea22f25df9201aa84fb854888746fb2169b70f49c05388385f9c72`，manifest
  SHA256 为 `ffec1ea530685ea598378239576ba826c06b6ffe4c356f4ac5cd7c33469a7278`。
  新 R2 草案仅修正名称与正反 fixture，旧 checker 下回归 exit 1，新 checker 下
  12 个纯契约测试及 9 个外层测试 exit 0；读取未改 R1 archive 的诊断也通过。
  诊断不改变 R1 的拒绝结论；新工具独立 peer 和 fresh VM 正式门已由上方 R2 完成。
- 独立 q 工作树已完成 output quota 的原始 spool、配置/状态版本、public API、
  snapshot reader 与实际启动入口接线。captured outcome 缺 terminal、分页实际字节
  与 retained counters 的问题已通过先失败后通过的普通回归修复；实际 EnsureInit
  注入测试与独立审查通过，重试保留原 config、launch journal 和截断 spool。
  84 个文件先冻结为 `9c7381d16bf11ca6395ebded04485c5ba24b13c6`，合入已验收的
  Workspace/reconnect 为 `22b7f8b8ca63a21f88e1c661a27bce3d836955c2`，再仅合入正式
  文档，形成 clean 候选 `715fee8b38a8a7ce05e6c11c0fb145e49868cc7c`。
  R1 run `m5q-r1-715fee8-20260908t083415z` 的十项完整候选普通门、全新 KVM 两个
  quota 场景与 guest cleanup 均 exit 0；host60 exit 1，原因是冻结 checker 把成功
  create 保留的未执行 rollback acquisition plan 当作未知/活动回滚。因此本轮
  **host_gate_rejected，不是 Verified**。VM 正常停止 exit 0；失败证据只读封存，
  summary SHA256 `f6676c25ed83fcfc04a0c2899fd2915692738186c0d6e17566fd46cfa91b712a`，
  manifest SHA256 `2c397dca09e75fc021434600d4ce6b4aa73efbc039fa8f8b2cf95a4a4ceb49d0`。
  两份 manifest 共 283 项独立重算通过，302 个路径均无写权限，实时 runner 为
  stopped/exit 0/PID 0。首次失败封存脚本误拒绝合法的空 host60 stdout，exit 1；
  原始脚本、已写材料及工具记录均保留，新 resume 脚本先逐字节核验部分材料后
  完成封存，未覆写失败记录或运行成功门。
  新 R2 工具只修改 checker、fixture 与说明共五文件：严格校验未执行计划与原
  receipt 的完整绑定；使用生产定义的 Sandbox 清理顺序；按 helper 的实际返回值
  读取 ErrorEnvelope；要求 Container delete 的原 host_binding 和 removed。
  HTTP 412/404 由真实 suite 断言，raw 仅保留 envelope，不能声称独立重算了 HTTP
  status。R1 原 archive 未改，在 R2 inner 与外层事实联检中 exit 0；四组纯测试
  4/7/4/15、15 项 shell 语法检查，以及原状态 12 正例/96 重签负例均通过。
  R2 工具 manifest SHA256 为
  `c22301e061a17a1c9a5add14dad6449ea87871c5400da08ec56be942c7c7eaa2`。
  后续 R2 独立 peer 与新 VM 正式门已由下一条完成；R1 的失败结论不改变。
  早期 core/init 的单独原始日志未留存，不补称该证据；R1 的完整候选门日志已保留。
- Output quota R2 在同一 clean 候选 `715fee8b38a8a7ce05e6c11c0fb145e49868cc7c`
  的 fresh KVM 完成两个真实场景；十项普通候选门、suite/cleanup、host60、正常
  停机和封存均 exit 0，无 fail/skip。run `m5q-r2-715fee8-20260908t090641z`；
  summary SHA256 `87ad6371aef4085f550cc6964a0f6ae21daff7366582cf8b28e4a0b7270c2fea`，
  manifest SHA256 `7222e890b9e9362b544cbcef12794decfd4278965650c72b133d87cc75911eed`。
  两份 manifest 共 276 项独立重算通过，297 个路径无写权限，实时 runner 正常停止
  exit 0/PID 0。82 个已审文件接回原开发树前再次核对原父版本或不存在，其余
  516 个原路径、HEAD、分支和索引保留；560 个 Go/module 文件与验收候选全等。
  接回后的 gofmt、全仓 test/vet、tagged 空集编译和 diff check 均 exit 0。
  R2 独立 peer 的四组纯测试、15 项 shell 检查、12 个原状态正例、336 个重签状态
  反例和 24 个重包原 archive 反例全部符合预期。R1 原件/工具保持不变。
  正式范围是正常二进制输出、共享编码配额截断排空、自然 exit 23、Stopped 后
  daemon 实例重开与完整清理；HTTP status 的原件限制及未覆盖项见
  [正式记录](../integration/rootful/README.md#m5-output-quota-2026-09-08-正式验收记录)。
  运行中重连、nil legacy 的组合门、OS crash/reboot、I/O fault、长期压力仍未由
  本轮证明。M5 未完成，M6 尚未开始。
- Attempt wall-time 的第一部分已在独立
  `/home/steven/m5w/walltime-20260908` 完成 53 个文件的策略/API/domain 传递、
  FileStore14 和 bundle/config6；普通全仓 test/race/vet、tagged 空集编译与 vet
  均 exit 0，独立策略/编码/历史兼容/入口检查与跨层 peer 均通过。
  旧 v1–v5 wire golden 来自实际父 revision 编码，初次 fixture 编译错误及旧测试
  写死当前 schema13 的失败日志均保留。53 文件按审查原字节冻结为
  `0ec2648176342e411a884591ac8aee1675aeadad`，当时未接回原开发树，现已随下述最终候选纳入。
  第二部分已完成持久单次起点授权、BOOTTIME timerfd、独立到期监督、全后代回收、
  terminal3/observation2 与 state15 结果迁移；两个临时执行拒绝门已移除。
  最终候选 `db5c7c8eda94b5bb89fb470597ef59e60f3d89b9` 在新 KVM run
  `m5t-r3-db5c7c8-20260908t122244z` 通过三个真实场景、全部证据门、清理、正常停机
  和封存，并已把 103 个变更的 Go 文件纳入原开发工作树；618 个 Go/module 文件与
  已验收候选逐字节一致，原暂存区保留。原 R1 的 CGO 配置失败与 R2 的身份校验失败
  仍保留，未改写为通过。R3 实测 exe link 为 `/bin/mydocker-m5-wall-time-probe`，
  由原安装 inode 与内容摘要绑定；源码及工具独立审查的全部阻塞项已闭合。
  具体事实、hash 和限制见[正式记录](../integration/rootful/README.md#m5-attempt-wall-time-2026-09-08-正式验收记录)。
  当前 capability discovery 尚无 wall-time 项；本门不覆盖 image/Workspace 的真实组合、
  suspend、OS crash、reboot、完整故障矩阵或压力。M5 未完成，M6 尚未开始。
- Workspace R6 候选 `ba232f64de2ac5a59b010fe5b6618a12212b4361` 已完成十项普通
  clean-candidate 门，并在新 KVM 通过 RW persistence/daemon reopen、next Attempt
  RO/reopen、exact final cleanup 三个真实场景，无 fail/skip；独立原始证据门、正常
  停机及封存全部 exit 0。run `m5w-att-r6-ba232f6-20260908t065551z`；summary SHA256
  `d2a0a53a7399325c42fd507e57e68929c0e273d46c2896a2fcdd948863f281eb`，manifest
  SHA256 `e84b58dce5c597f3c31b7a1a2ef717b9ec37ed08203509b89b4b51483068c40a`。
  两份 manifest 的 336 项另行重算通过，全部路径只读，实时 runner 已停止 exit 0。
  正式范围和边界见[挂载记录](../integration/rootful/README.md#m5-workspace-attachment-2026-09-08-正式验收记录)。
  Output quota 和 reconnect 的后续状态见上；两者都不能沿用本轮 Workspace
  恢复行为的证据。M5 未完成，M6 尚未开始。
- Workspace R5 候选 `fc6605668c7521327441850b1c738e4ae9a083d7` 完成十项普通
  候选门，VM 已启动并固定 SSH 身份，但尚未 stage 源码或运行任何 guest phase。
  后半流程复核发现归档入口仍请求 128 帧，以及 suite/checker 错误要求已释放
  Attempt 的 mount namespace inode 不被下一次分配复用；因此在套件开始前正常
  停机 exit 0。run `m5w-att-r5-fc66056-20260908t063158z` 的 118 个文件以
  `aborted_before_guest_staging_and_suite` 只读封存，suite status 为 null；这是
  源码审查发现，不能记为真实 suite 失败或通过。abort summary SHA256 为
  `d99c7e761d378a91426762096726aeb348281ae0c13f276ec8947311528d1ae4`，manifest
  SHA256 为 `2562e7207a41af7d67f77a804ad2abfdb4a99de570e838008535ae9e3753d772`。
  开发树让 observer 与归档共用每页 100 的公共客户端入口，移除跨已释放 namespace
  inode 不等断言，保留 source 相同、owner/pin unique mount ID/rootfs/snapshot 独立
  及同一 Attempt 重开前后全身份一致。三包普通 test/vet、daemon race 和 tagged
  compile/vet 均 exit 0；tagged 仅编译，未运行 rootful 用例。新候选真实门仍待执行。
- Workspace R4 候选 `ae7c01953aa772f79ebf846e3935ad1973e81859` 的十项普通候选
  门、fresh VM prepare、独立 workspace-roots 校验均通过。run
  `m5w-att-r4-ae7c019-20260908t060859z` 中首个 Create 和 Start 均 succeeded，
  当前 Attempt 为 Running、lease 为 Attached，原始 workload.log 为 12584 字节。
  suite 随后在首次读取 facts 时 exit 1：观察辅助代码请求 128 帧，而真实公共
  client 明确只接受 1–100，故尚未读取完整 facts、重开 daemon 或进入 RO/cleanup。
  新 VM 正常停机 exit 0，332 个证据文件以 `suite_failed` 只读封存，未运行成功门；
  failure summary SHA256 为
  `87c07fa3470468e0ad7e27b36c84a71e588048efb744337bbabb9a63a072dd56`，manifest
  SHA256 为 `23cf478308e687064e3c6e0d6df55c7f0bb08e9128e34e601e0c44972908fc1e`。
  开发树将同一 observer 抽到普通测试文件，保持原单 deadline/32MiB/完整 JSON
  边界并改为每页 100；真实 UDS 多页回归由上述 invalid_argument 的 exit 1 变为
  exit 0。peer 另发现完整首条恰在页末时会忽略下一页已知尾部，新增 105 字节跨页
  反例先 exit 1，再以完整行时拒绝 HasMore 修复。独立 reconnect 工具也修正了
  public process identity 哈希投影误判及跨已销毁 namespace inode 合法复用误判；
  只通过普通契约检查，尚无该 reconnect 的真实 VM 结果。M5 未完成，M6 未开始。
- Workspace R3 候选 `539e39554db3ff6bfaee1f597d1da659b572daf7` 已完成十项普通
  clean-candidate 门，新 VM 也已启动并 stage 源码；尚未运行 guest prepare、roots 或
  suite 时，源码复核发现 workload bootstrap 只接收 config v2/v3，误拒绝有效的
  Workspace config v4。在该 clean candidate 上仅添加外部普通测试 overlay，RW/RO
  与有无 devpts 四种组合均复现相同拒绝（exit 1），没有执行特权测试。
  VM 正常停机 exit 0，123 个证据文件以 `aborted_before_guest_prepare_and_suite`
  只读封存，suite status 为 null，不是 suite failure，也不是验收通过。run 为
  `m5w-att-r3-539e395-20260908t054508z`；abort summary SHA256 为
  `90f51bcd279e724dcdab0d4e4c1725681232d5c1518e73a05704cffba244cac9`，manifest
  SHA256 为 `5536ce88686ea48f0d6f714536ba5618124c3180888204b9379b01cf9bb48981`。
  开发树已窄修 v4 启动入口，完整 lease/view/security/owner/digest 原样保留；四种
  round trip、重签漂移和原始 JSON 缺项反例通过，相关四包 test/vet、两包 race
  均 exit 0。新候选真实全链门待执行，M5 未完成，M6 尚未开始。
- Workspace R3 准备：restrictive umask 窄修已在独立工作树完成普通子进程复现、
  六包 test/vet 与三包 race（均 exit 0），并经两轮源码审查后合入开发树；原 HEAD、
  分支和索引保留。固定 mkdir 前必须显式分离本 helper 的 CLONE_FS，再设置并恢复
  私有 umask；恢复失败不会发布 ACK，不能声称失败时一定恢复成功。
  R2 的错误 O_PATH 断言已用纯测试 helper 修正，新 R3 工具保留实际失败原件作为
  回归，并重新生成不补造 UUID/generation 的 Go 1.22.2 synthetic wire。旧失败 run
  与旧工具不修改；后续冻结及 R3 中止记录见上。独立 reconnect 套件已补齐完整
  /proc probe argv0、host mountinfo/nsfs 残留检查和非零 VM UUID 门，普通契约检查与
  tagged 编译/vet exit 0，仍未运行其特权测试体。
- Workspace 全链 R2 候选 `cd3eb10bb85b80208abe894e0e226341641d5f98` 已包含
  post-pivot current-root opener 修复；十项 clean-candidate 门、fresh VM prepare、
  独立根 preflight 均 exit 0。run `m5w-att-r2-cd3eb10-20260908t051232z` 中首个
  CreateContainer 已成功返回 Created，持久 lease 为 Attached；suite 随后在采集
  mount-prepared journal 时 exit 1，尚未调用 Start，另外两个子场景未运行。
  实际 detached O_PATH tree 的 UUID 为空、generation 为 0；suite 和冻结 inner 却
  错误要求这两个 ioctl-only 字段等于可读 source 的值。源码及独立复核确认，生产
  mountReadback 会用 O_RDONLY 重新打开已挂载目录，完整校验 source UUID、inode
  generation、UID/GID，并绑定原 tree 的 device/inode 和两个 mount ID。后续需要
  修正 suite、新版工具和曾强填这两个字段的 synthetic golden，保留完整身份验证；
  不能把这个失败 run 改写为通过。新 VM 已正常停机 exit 0，331 个文件以
  `suite_failed` 只读封存，最终清理未通过，未运行成功 gate。failure summary SHA256
  为 `32d5e1478591493252d51e41a2b000321b654f1acbf1827ffd05455ff58967b5`，manifest
  SHA256 为 `cd0d80e40bb9c9f9ffad6df0640c974d2f94eca7393dfe5168196b4333a8b3e8`。
  同时发现的 restrictive umask 导致新 `/workspace` 不满足 0755 的窄修，正在独立
  `/home/steven/m5w/umask-20260908` 审查实现，不属于该冻结候选；本轮 umask 仍为
  0022。supervisor reconnect 的实现及两个自然退出 rootful 场景也仍在独立工作树，
  尚无真实 VM 通过结论。M5 未完成，M6 尚未开始。
- Workspace 全链首轮候选 `835153c2d430c048dc06a3555b0fe4003bd1972b` 的十项
  clean-candidate 门全部 exit 0，新 VM 的 prepare 与独立根 preflight 通过。
  run `m5w-att-r1-835153c-20260908t045141z` 在首个 RW CreateContainer 的 PID1
  rootfs 准备阶段 exit 1，尚未执行 workload，另两个子场景未运行。pin 已创建并随
  Attempt 回滚，Sandbox keeper/cgroup 等失败现场被原样保存；不声称最终清理通过。
  源码复核定位到 post-pivot 调用了明确拒绝 `/` 的通用受管路径 opener；普通测试
  的替身此前允许该路径。已窄改为已有的私有 current-root O_PATH primitive，保留
  通用路径拒绝规则。真实 guard 普通回归先 exit 1 后 exit 0，isolation/shim 普通、
  race 与 vet exit 0，尚待新候选 VM 重验。本轮原始 umask 为 0022，不能归因为 0077。
  首轮 VM 正常停机 exit 0，331 个证据文件以 `suite_failed` 只读封存；failure summary
  SHA256 `c75cc09f20958ca46b4cb00ef7ab10bf7871454e7377678024355b89a93419ca`，
  manifest SHA256 `43cd16aa5c4137025bb4151d5aa2822ecfd3c91f97e09d7ebe56d6b4edbd8ff5`。
  没有运行成功 gate 或把失败改写为通过。独立 supervisor reconnect 补丁仍在
  `/home/steven/m5w/reconnect-20260908`，未合入该 Workspace 候选，真实恢复门另行验收。
- 后续 Workspace 组合已接真实 source Service、pin/mount backend、engine 与公共
  API/client，以及成对的 daemon storage flags。创建在 Pin、rootfs ACK 与 Attached
  各自持久化后才返回 Created；清理分别提交 MountAbsent、PinAbsent 和 Released，
  才进入旧 rootfs/cgroup 逆序回收。只读 source verifier 绑定同 Store View 全图，
  无配置但保留 Workspace/lease 时在其他存储构造或恢复之前失败。
  组合测试发现 `Adopted` 后置更新误改 acquisition receipt hash，已用共享原始投影
  窄修，并保留 owner/evidence/attributes 等其余字段的严格校验。
  最新开发树 `go mod verify`、全部 cmd/evaluator 构建、`go test ./...`、`go vet ./...`
  和相关 API/source/engine/state/daemon race 均 exit 0；先前 hash 失败不计作通过。
  source 与 backend/engine 交叉审查、实际 syscall 路径审查已完成；新增全链 suite
  的 tagged 编译/vet 和内嵌固定 probe 的单独编译均 exit 0，未执行特权测试体。
  套件固定三个串行子场景、两个 Attempts，按完整换行 JSON 记录等待分批输出，
  最终全工作根 mount 清单只允许身份不变的 operator pin-root 基础挂载。
  候选 worktree 为 `/home/steven/m5w/a-20260908`，分支
  `codex/m5-workspace-attachment-20260908`；首个源码快照为
  `c0603c58a3fca68256b30a0481de621dd83e4389`，后续完整记录等待修正以追加 commit
  保存，不重写历史。完整记录等待修正已保存为 `56da0fd4877170542af93c62a9f6e3d1c935f465`。
  后续源码审查发现，`O_TMPFILE` 经 linkat 发布后仍不能将原匿名 dentry 作为
  move_mount 目标；已改为从保留的 root FD 重开命名 leaf，完整比对身份后挂载。
  原候选加普通测试 overlay 可复现失败（exit 1），修复后对应测试及 workspace
  普通/race/vet 均 exit 0，独立只读复核通过；journal、receipt 和 schema 未改变。
  此修复将以追加候选提交保存。独立 toolkit 的外层 82 项、runtime 47 项纯契约检查
  exit 0，inner 收尾中，
  新全链 VM 尚未运行。当前不能将该组合标为 Verified，也未发布 Workspace capability。
- Workspace v12、borrowed helper 与三场景 source suite 已固定为 clean candidate
  `4f7f4cf48cfb7bf41746de5688a58d6c4ed4b1af`，source
  `/home/steven/m5w/s-20260908`，branch `codex/m5-workspace-source-20260908`。
  479 个源码文件逐字节保存，原开发分支、HEAD 和索引保留。
  首轮真实 suite exit 0，但原 host gate 因错误要求“前一个子测试 PASS 必须早于后一个
  RUN”而 exit 1；独立检查还发现 Go 空附加组可编码为 `null`。首轮 VM 正常停机，
  原证据以 `host_gate_rejected` 只读封存，没有改写为通过。
  修正仅发生于独立 `toolkit-source-r2`，用真实 Go 1.22.2 普通 fixture 复现后，8 组
  inner、39 项 outer 和十项 clean-candidate 检查全部 exit 0。
- 同一源码在全新 run `m5w-src-r2-4f7f4cf-20260908t025634z` 通过三个真实 ext4
  子场景、七份空残留清单、完整 host gate、正常停机、封存及最终 manifest 复核，均
  exit 0。仅 scope `M5-workspace-ext4-source-backend-v1` Verified；summary SHA256
  `9a64a05b5358109f1f81d266dce890e061e29f9a6c29bdd97d99fe0acf4e9257`，manifest SHA256
  `682e687e63bd187acd0388d8b39f4f058d47002efc5bebb2fc9149352f1a9bf9`。
  [完整记录](../integration/rootful/README.md#m5-workspace-source-2026-09-08-正式验收记录)
  明确排除新 Discovery/service、公共 API、attachment/pin/mount、跨 Attempt、reboot、
  hostile disk bounds 和性能。后续工作树已继续实现 bundle/config v4、rootfs ACK v3、
  独立强 namespace/cgroup 读回及 cleanup quiescence，不在该 frozen revision 的结论内。
- Workspace v12 内部协议已完成：持久 Pin/Mount/Cleanup 意图、独立 MountAbsent 与
  PinAbsent 提交、受限 receipt rediscovery，以及旧 v11 未知副作用的保留。
  交叉审查修复 MountAbsent 已提交后 reboot 导致 PinAbsent 无法推进的窗口，新增
  同 boot、跨 boot 和再次 reboot 的 FileStore 重开反例；不改写旧证明或伪造旧 boot。
  domain/operation/ownership/state/lifecycle 五包普通 test、race、vet 与 diff check 均
  exit 0，相关 Go 文件 gofmt 无输出。真实 namespace/rootfs/source 对应关系仍必须由
  后续 backend 在强身份 FD 下构造和复检，state 不把摘要当成内核存在性证明。
- borrowed mount helper 与三场景真实 ext4 source suite 已写入开发工作树。前者普通
  isolation test/race/vet 通过，后者普通 workspace test/race/vet、rootful tag 仅编译/vet
  通过；没有在开发主机执行特权实验。该源码冻结与后续真实 source 结果见本节顶部；
  borrowed helper 的真实 namespace/mount 行为仍待单独验收。
- 已补充 [启动说明](quickstart.md)，明确三个程序的构建、VM 前提、daemon 与 CLI
  调用顺序及 cleanup。依赖验证、三个显式二进制构建、CLI 测试和 diff check 均 exit 0；
  说明本身不代表生产部署或一次新的 rootful 验收。
- Workspace phase/lease 反例已修复：先在事务内写入合法 Created/Running 边，再写入
  generation 事件和 observation；生产校验未改变。断言收紧为明确的 Workspace graph
  拒绝原因，并验证两个失败事务都没有改变持久文件字节。
- 聚焦测试由 exit 1 变为 exit 0。五包 test/race/vet 以及当前全仓
  `go test -count=1 ./...`、`go test -race -count=1 ./...`、`go vet ./...` 均 exit 0。
  原始输出保存在 `/tmp/mydocker-resume-20260908-{test,race,vet}.log`，固定候选时一并保存。
  当时尚未验收真实 Workspace ext4/mount/namespace；后续 source 验收见本节顶部，
  完整 Workspace capability 仍不能发布。
- 日志 R2 的 23 项 pure fixture 和十项 clean-candidate 门均 exit 0；全新 run 为
  `m5o-r2-72221d9-20260908t013750z`，四个真实子测试、五 Attempts、清理、host gate、
  正常停机、封存和最终两份 manifest 核验均 exit 0。仅该日志完成增量 Verified，
  summary SHA256 `b82cecd7f15ad846f3d6fa136fb972cfae122c630474b79f4dc88bfe57466aec`，
  manifest SHA256 `cc46b1f256c1c26a82d1555a682de9c06cfa04a7d474f65d21a76e2f4fcc5a91`。
  详见 [日志正式记录](../integration/rootful/README.md#m5-log-completion-2026-09-08-正式验收记录)。
- 现有 Workspace 内部实现固定为 `4bb7e6049605c3eaf4584568e36a121bae3b9ea1`，
  branch `codex/m5-workspace-20260908`，source `/home/steven/m5/workspace-source-20260908`；
  源快照保存于 `/home/steven/Documents/mydocker-acceptance/m5-workspace/formal/source-snapshots/20260908t014250z`，
  468 个源文件与原树逐字节核对，原 HEAD/index/branch 保持不变。
  首次 clean 检查因既有 UDS fixture 在较长 checkout 下需要 109-byte socket 而失败；
  失败保存在 `candidate-gate/`，未改源码或 socket 校验。
  同一提交移至 `/home/steven/m5w/c-4bb7e60` 的 clean clone 后，依赖/构建/全仓
  test/race/vet、rootful tag 编译/vet、diff check 八项均 exit 0，manifest 复核 exit 0。
  `candidate-gate-short-path/files.sha256` 的 SHA256 为
  `c2f3be17a4d2acd0975250edf43df81d8823d838e4a562fa95688d9a9d7ad096`。
  这是非特权源码检查，仍不是 Workspace 内核验收。

## 2026-09-07 暂停交接

按用户“整理目前的进度，我有别的事情去做”的要求暂停。不要自动启动新实现、新 VM
或 M6；用户回来后从本节续接。项目总状态仍是 **M0–M4 指定范围 Verified，M5 In progress**，
完整 roadmap 尚未完成，不能宣称 hostile-code readiness、生产可靠性或性能提升。

### 本次已固定的结果

| 项目 | 精确结果 |
| --- | --- |
| M4C | `3dabc377a70dfc147e58ddac9a1b7ce05b47d84c` 正式正确性/evaluator 门已通过并封存；cold/warm 各一个诊断样本，不构成稳定性能基线 |
| restricted-v1 | `17a09bbadb523578553baae2789bf1c0a96562f7` 首个完整增量通过；新组合候选 `72221d97f0b78bcb53a23e0408d26fb43a8e1460` 也已完成独立安全回归、正常停机、封存和 manifest 复核 |
| private-devpts | 根目录权限修复候选 `e67a4a3fdb9d2050576fe03eddf510ae9edf3f63` 的 A1/A2 正式门通过；同一新组合候选 `72221d97` 的独立 devpts 回归也通过并封存 |
| Attempt 日志完成 | `72221d97` 已实现独立 footer/terminal 绑定和 `logs.completion` API。首轮真实 VM 的四子测试、五 Attempts、清理均通过，但 host gate 拒绝一条未列入工具合同的既有 daemon-restart state operation，**尚未正式 Verified** |
| Workspace | 开发工作树已有 domain/ownership/state/lifecycle 的资源/独占租约/失败创建回滚、FileStore v11，以及 `internal/workspace` 的 ext4 持久源后端。没有公共 Workspace API、capability、实际 attachment、namespace pin 或真实 Workspace VM 验收 |

组合候选的 clean source 是 `/home/steven/m5/output-source-20260907`，branch
`codex/m5-output-20260907`。它不含之后的 Workspace 改动。原仓库保持 `mydocker-2.0`、
HEAD `1531ed4d130803e7fb08240ad3eb4e00da51f1ce`，原索引和用户变更未被重置或暂存；
Workspace 最新改动仍未形成独立 clean commit。没有 push，没有开始集群工作。

### 当前证据位置与后续日志验收

验收根为 `/home/steven/Documents/mydocker-acceptance`。本次三个 run 都绑定完整
`72221d97f0b78bcb53a23e0408d26fb43a8e1460`；它们的候选 bundle SHA256 为
`dd4e09b97d3ad5a9359be0f48d4176ee9a8dc72bb8d9fd86d8205040d8224898`。

- 安全：`m5-security/evidence/<commit>/m5s-72221d9-20260907t080053z`。
  summary SHA256 `53bb60041fbe1d009ccf1487a2b7f428b2a2feda46375f7dc2a62abf5c6fe9f0`；
  manifest SHA256 `9c2c1e38917b9b7d14ab9efa9f8b8e4b2a793587a0db466d9f38e53e6a68ce57`。
- devpts：`m5-devpts/evidence/<commit>/m5d-72221d9-20260907t080053z`。
  summary SHA256 `18f12e0f8b3e83493a6a12c0008457247928f29dddc0867b1309a2dfbbb16a16`；
  manifest SHA256 `a22ac80ec1b40ac5e4dac67e4a465042b6c52efe289155206aa6540680ea55d1`。
- 日志首轮：`m5-output/evidence/<commit>/m5o-72221d9-20260907t081935z`。
  `41/50 m5-output` 返回 0，`60-verify-m5-output.sh` 返回 1：
  `unexpected internal lifecycle operation`。原冻结 toolkit 和原始证据不改成成功。
  failure sealer 为 `m5-output/diagnostics/seal-host-gate-rejected.py`；它只封存失败，
  独立区分真实 suite PASS、host gate rejection 和后续只读重现，不产生成功 gate。
  失败封存已完成，sealer 返回 0，状态为 `host_gate_rejected`；随后两份清单的
  `sha256sum --check --quiet` 均返回 0，原始 run 已只读保留。
  failure summary SHA256 `2a8c603b7cf82940fb10b9d27e32fc7abb47596b151fc5168b097a9fc19b52d6`；
  failed manifest SHA256 `d66e389e2aba47f20b947e70529c703ab031def02c0176bab22f60e11cc51618`。

日志失败已定位为工具合同遗漏：signal 场景主动在长期 workload 存活时 Stop/Start
了 daemon；冻结源码既有 recovery 必然记录一条 `identity-unknown/DaemonRestart`
state operation。它只改变 condition/last observation，保留 process identity、spec、
streams 和 pending outcome；后续 Kill 记录真实 SIGTERM、OOM=false 并清除 condition。
这不是日志代码引入进程身份丢失，也不表示 M5 supervisor reconnect 已完成。

未冻结的 `m5-output/toolkit-r2` 已窄修：只允许 s 场景的这一条精确 state operation，
复算完整 fingerprint 并绑定原 Start pair、原子事件和后续 Kill；其他 reconcile 仍拒绝。
23 项 pure fixtures、Python AST 返回 0；对首轮原 archive 的只读诊断返回 0；独立源码
复核未见阻断。**没有运行 R2 的 00，也没有启动新 VM**，不能用这些检查改写 R1 结论。

### 最新代码检查与已知问题

- 较早一轮全仓 `go test ./...`、`go test -race ./...`、`go vet ./...` 均返回 0；
  它们发生于最后几项 Workspace 状态审查修复前，不能代表最新补丁全绿。
- 持久源后端的 identity/Prepare/OpenSource/Remove 普通测试与 race/vet 已通过，
  使用临时目录及注入 ext4 ioctl 身份，不在普通主机执行特权实验。真实 atime 自动
  更新场景因宿主 noatime 明确 skip；纯 Stat 测试另行覆盖仅 atime 变化不误拒。
- 最新 `go test ./internal/lifecycle -run '^TestWorkspaceAttemptPhaseAndActiveDeleteGraph$'`
  **返回 1**，位于 `internal/lifecycle/workspace_test.go:803` 的第一个 Created 场景：
  `event generation 1/1 does not match resource 1/0: invalid state record`。
  当前判断为新反例 fixture 的事务组装顺序错误，尚未触达所要验证的 Workspace 门。
  必须先 Put Created，再 append event/SetLastObservation；Running 不能直接从 Creating 跳转。
- 最终五包 `go test ./internal/domain ./internal/operation ./internal/ownership ./internal/state ./internal/lifecycle`
  因上述 fixture 返回 1，串行的最终 race/vet 未运行。独立 state 测试与 state/lifecycle
  vet 返回 0；这不能代替失败的 lifecycle 场景。不要把当前 Workspace 标记为验收完成。
- 四项生产审查修复已落：rollback 后迟到 acquisition 拒绝、历史 Workspace response
  与原 operation 绑定、Created/Running 必须有 Attached lease、底层删除要求 exact active
  operation/index。待修复 fixture 后重新完成最终验证。
- 持久源的最早 `mkdir -> owner durable` 崩溃窗口仍保持 unknown，不能自动取消；
  超过 256 层的纯深目录链不会靠相同重试自动清理。完整限制见
  [Workspace 后端契约](features/image-filesystem.md#m5-workspace-的持久源后端)。

### 安全停点与续接顺序

所有已启动的专用 VM 均已正常停止，child 与证据保留；没有需要用户照看的运行中
workload。代理停止新增工作，不创建后台定时任务。

1. 修复上述一个 Workspace 测试 fixture，完成最新五包及适用全仓 test/race/vet。
2. 用 `toolkit-r2` 和全新 run/child 重跑 `72221d97` 的日志正式门；R1 失败证据已封存核验。
3. 将 Workspace 内部状态/持久源形成独立、可复现的 clean candidate，再接实际
   namespace pin 与 RW/RO attachment、版本化 bundle/config、engine 回收和公共 API。
4. 继续 M5 的 PTY/流式交互与有界输出、LSM Executor/command 边界、磁盘配额、
   supervisor recovery 和故障/压力/Agent 组合验收；不自动开始 M6。

pin 的下一个关键约束：旧 slim inverse 在 init absent 时假设 namespace 仅由 wrapper
持有，新增持久 pin 后此前提失效；只有独立附件及 pin 有完整 absence/release 才能让旧
rootfs/namespace cleanup 成功。helper setns 后 root/cwd 以及 host proc FD 的实际语义仍需
按 Linux 6.8 主源核验，不能沿用互相矛盾的口头推断；目前未实现该 helper。

## 目标与边界

本任务已完成指定 M4C revision 的正式验收，正在实现并验证 Coding Agent 使用 mydocker
作为执行容器所需的能力。完整需求以 [工作负载契约](features/coding-agent-workloads.md)
和 [M5 路线图](roadmap.md#m5监督与可靠性)为依据；本计划不以文档、编译通过或缩小
workload 范围代替行为验收。

外部 Agent Runtime Gateway 负责命令调度、产品策略和日志转写；容器内长期 Executor
承载多条 command。mydocker 保持节点生命周期和内核资源权威、一个 Ready Sandbox
最多一个 active Attempt，以及原始执行证据与派生摘要分离。命令级协议由外部
Executor/Gateway 提供，不能因此遗漏 mydocker 必须提供的隔离、挂载、流和恢复能力。
不引入集群调度，不自动创建 cluster 分支，不要求 native ExecSession 或内存快照。

## 执行与证据

### 1. 固定并验收 M4C 候选（已完成，指定 revision Verified）

第六轮 `m4c-3dabc37-20260907t033345z` 已闭合以下正式门，仅绑定 commit
`3dabc377a70dfc147e58ddac9a1b7ce05b47d84c`。完整证据身份见
[M4C 正式验收记录](../integration/rootful/README.md#m4c-2026-09-07-正式验收记录)。

- 保留开发工作树；在独立 checkout 中提交其精确候选内容，记录源 HEAD、diff 和文件
  清单，使源码、二进制、测试、输入与证据都绑定同一 candidate commit。
- 在 clean clone 中执行依赖校验、构建、无缓存普通测试、race、vet 和 rootful-tag
  编译/vet。普通宿主机不执行特权测试。
- 使用 `/home/steven/Documents/mydocker-acceptance/m4c/toolkit` 的固定资产和严格
  host-key pinning，创建 correctness/evaluation 两个独立、全新的 KVM 子盘。
- 在 guest 内完成显式只读 preflight 后，运行 production network suite，验证策略、
  连续 Attempt 身份、daemon reopen、并发分配、foreign-object 拒绝、churn 和逆序回滚。
- 正确性 gate 通过后运行 cold/warm 公共 API evaluator，检查 raw-v8 完整性、阶段顺序、
  环境与 build identity、清理和外层退出状态；保留失败证据。
- 正常关闭两台 VM，检查 retained child/backing chain，封存 summary/manifest/hash。
  只有这些证据共同通过后，才更新对应 revision 的 M4C Verified 声明。

### 2. 实现 Agent 所需能力（进行中，M5 In progress）

首个固定 `restricted-v1` 增量的 API/domain、FileStore v9、bundle v2/config 绑定及
固定策略代码已加入开发工作树；workload bootstrap、clone-time pidfd/ptrace 最终 exec
读回、独立 config v2 与 unknown-start terminal v2 已接线并通过非特权测试/race/vet。
首轮 VM 发现 pivot 前 proc 视图错误；修复后的第二轮通过策略读回，但探针错误分类
Go 1.22 自建 wake pipe。第三轮通过首场景的完整策略/拒绝/后代继承及输出检查，随后
清理测试误将保留的历史诊断文件当作残留。第四轮修正后首场景完整通过，随后又发现
测试把服务端 RemoteError 当作本地 v1.Error。修复全部相关断言并补充真实 UDS 客户端
纯回归后，第五轮候选 `17a09bbadb523578553baae2789bf1c0a96562f7` 的九项普通门、
完整固定安全 VM 套件、活动资源清理、正常停机和证据封存均通过；仅该增量 Verified，
不构成完整 M5 的通过证据。capability discovery 与
精确 Attempt 的 bounded durable wait 已实现并通过非特权测试；它们不表示日志 EOF。

下列分组用于独立 review 和验证；它们共同构成最终目标，不以其中一个分组代替整体。

| 分组 | 必须交付的行为 | 完成证据 |
| --- | --- | --- |
| 安全与资源 | 非 root workload、UID/GID、capability/NNP/seccomp/LSM 策略、受控 proc/dev/mount、禁止宿主 socket、可信 Executor 与命令子进程边界；CPU/memory/pids 之外的 FD、disk/inode、I/O、wall-time/output 限制 | schema/migration/recovery 测试；专用 VM 的 kernel readback、越界访问和资源耗尽场景 |
| 交互与原始输出 | capability discovery、durable wait/watch、可重连 Attempt stream、EOF/gap/truncation、总量 quota/反压、明确取消语义；Executor 所需的 pipe/PTY/devpts/stdin/resize/signal 条件 | 高输出、慢消费者、断线追帧、stdin EOF、PTY、终态顺序和 cancel race 测试 |
| Workspace | 独立 owner-bound Workspace、受控 RW/RO mount、跨 Executor retry 保留、配额、artifact 导出和最终清理；不转让 Attempt upper/work | 挂载与生命周期测试、路径/symlink/rename 逃逸测试、重建 Executor 后数据保留与 rootfs 隔离 |
| 长期监督与恢复 | keeper/init/supervisor 可重连行为、持久终态、整棵后代树收敛、明确 runtime loss、状态在线容量管理与日志保留 | daemon/Executor/client/child 分别崩溃的故障矩阵；setup/teardown 写失败；长期资源清单趋势 |
| Agent 组合验收 | 一个长期 Executor 中连续命令、后台服务与后续前台命令、受认证 control、显式 preview/default-deny egress、取消与重连、Workspace retry | 外部最小 Executor/Gateway fixture 通过公共 API 的完整场景；每层原始证据可定位，日志转写不改写底层 outcome |

实现每个持久字段前明确版本、迁移和未知/部分状态的恢复策略。先用当前 keeper/init
拓扑验证所需恢复行为，只有证据要求时才改变进程拓扑。安全限制属于功能完成门；M6
测量其开销，不能把强制执行推迟到 benchmark 阶段。

### 3. 整体验证与度量

- 在同一最终候选上重跑相关 correctness、rootful integration、fault 和 stress 门，
  明确区分历史 revision 的证据与最终代码的证据。
- 为 Agent Executor readiness、warm command、首个输出、stream reconnect、取消收敛、
  output spool、Workspace I/O 与端口路径保留真实输入、环境和逐样本结果。
- 现有 M4A/M4B 初始样本不能替代 Agent workload 基线；性能声明遵循
  [评测契约](../evaluation/README.md)。日志/token 压缩属于 Gateway 的独立评测。
- 结束前逐项审查工作负载契约的正确性、安全、恢复和压力门；缺失证据保持未完成。

## 当前记录

**最新结论：** 2026-09-07，第六轮 M4C correctness/evaluation、补充原始证据校验、两台
VM 正常停机与 host90 总封存均通过，`3dabc377a70dfc147e58ddac9a1b7ce05b47d84c`
达到 M4C Verified（正确性范围）。cold/warm 各一个正式调试样本、
`baseline_eligible=false`，不属于 Measured。M5 为 In progress；只有上表全部分组及其
正确性、安全、恢复和压力门都闭合，才完成 Agent 执行能力目标。

以下按时间保留每轮现场，失败轮次的状态只描述当时结论。

- 2026-09-07 任务启动时：上一轮只读审计和本地安全检查通过；M4A/M4B 历史
  summary/manifest/hash 已核验。当时 M4C 为 Implemented，尚无正式通过证据。
- 本轮开始时源 HEAD 为 `1531ed4d130803e7fb08240ad3eb4e00da51f1ce`，M4C Linux
  backend、生产装配、网络策略 schema、rootful suite 和 evaluator 仍在开发工作树中。
- 已确认固定 runner image、golden/base、Go/module cache 资产存在，旧验收 runner 已终止；
  这只是运行前准备，不是新一轮 guest preflight 或验收通过结论。
- 已在独立 worktree `codex/m4c-acceptance-20260907` 固定候选
  `528f8e70d430ccd1182f9d66f1063a613338678b`，源文件清单和 diff 保存在
  `/home/steven/Documents/mydocker-acceptance/m4c/formal/source-snapshots/20260907t020117z`。
  九项 clean-clone gate 均退出 0；来宾机离线构建和身份核验通过。
- run `m4c-528f8e7-20260907t0201z` 在网络 mutation 前的只读 preflight 失败：
  toolkit 将 nftables JSON 的 `metainfo` 元素当成 table，导致 `startswith` 收到 null。
  rootful 测试主体未执行；不得把它记为 M4C 通过。诊断归档位于该 run evidence 的
  `host/rootful-preflight-failure.tar.gz`，VM 已正常关闭（runner exit 0）并通过子盘结构
  检查，保留失败子盘与冻结 toolkit；修复后须使用新的 run 和全新子盘。


- 同一候选的第二轮 `m4c-528f8e7-20260907t021021z`：九项 clean-clone gate 与
  来宾机 prepare 通过；真实 rootful suite 退出 1，首个 bridge 场景的 Sandbox create
  失败，持久 operation 停在 `reserve_ip`。sealed phase 保留了 7 个 acquisition receipts、
  allocation、keeper 强身份和现场清单；无通过 gate，也未启动 evaluation VM。
- 对第二轮现场的独立只读诊断证明 keeper/network namespace receipt 有效，且 veth
  两端均已创建，但 host alias 为空而 peer alias 已写入。Linux 6.8 的
  `rtnl_create_link` 不应用 `IFLA_IFALIAS`，实际设置需要后续 `RTM_SETLINK`；候选的
  `LinkAdd` 假设因此不成立，严格所有权读回拒绝继续。源代码和诊断输出保存在该 run 的
  `host/namespace-diagnostic/`。该诊断不属于成功验收样本，未变更任何网络资源。
- 第二轮失败 VM 已正常关闭（runner exit 0），子盘结构检查通过；保留残留 veth、
  cgroup、keeper 的失败子盘，未通过手工删除或重新命名去伪造 cleanup 成功。别名筛选
  曾漏报无 alias 的残留接口；新 toolkit 的 absence inventory 同时检测保留的
  `mh[0-9a-f]{12}` 名称形态，但名称只用于报告残留，不能授权接管或删除。
- 并行源码审查发现其后还需修复接口 UP/默认路由顺序、局部配置回滚、缺失路由的
  `ESRCH`、DNAT 的内核规范化读回和普通 bridge 上不适用的 `sdifname` 匹配。
  这些修复必须进入新的 clean candidate，并在全新 correctness/evaluation VM 中验证；
  截至第二轮 M4C 仍为 Implemented，M5/M6 仍未验收。


- 修复候选 `857f7e7fb278694b3de95460504dec90485a002b` 对应源快照
  `formal/source-snapshots/20260907t023719z`（350 files）；第三轮
  `m4c-857f7e7-20260907t023737z` 的九项安全检查、prepare 均通过。真实 rootful
  suite 退出 1：已持久化 9 个 receipts 至 `attach_bridge`，随后 IPv4 configuration
  读回失败，daemon 私有 JSON 日志保留了关联 operation 的原始原因。
- 第三轮只读 strong-namespace-FD 诊断显示 host/peer aliases 均正确；eth0 UP 后出现
  IPv6 link-local，表明宿主 `all/default.disable_ipv6` 不会自动成为新 namespace 的
  策略。默认 IPv4 route 的实际 `Dst` 为 `0.0.0.0/0`，也不同于内部期望的 nil。
  需要新增 attachment 本身的 IPv6 强制与真实读回，并规范化默认路由表示，不能
  因本轮路由已安装就放宽未知字段检查。诊断位于该 run 的 `host/namespace-diagnostic/`。
- 第三轮 VM 已正常关闭，runner exit 0、子盘结构检查通过，失败现场保留；没有
  cleanup 通过记录，也没有开始 evaluation。截至第三轮 M4C 仍未达到 Verified。

- IPv6/路由修复候选 `bceb208790e658d727d2a1153b99c5cbd791e94c` 对应源快照
  `formal/source-snapshots/20260907t030045z`（356 files）。第四轮
  `m4c-bceb208-20260907t030109z` 的九项 clean-clone gate、34 项工具链 smoke 和
  guest prepare 均通过。真实 suite 的 `bridge_policy_identity_reopen_and_revoke` 与
  `explicit_default_deny` 通过，但 `concurrent_unique_allocation_and_port_conflict`
  的八个请求均触发共享测试 client 的两秒整请求上限，suite 退出 1。
- 失败 state 显示八个 operation 仍在推进 acquisition：四个已 checkpoint 至
  `reserve_ip`、四个至 `prepare_namespaces`；六个 allocation 地址各不相同。
  后续 fixture 的八个 Delete 均因 active Create operation 冲突，留下 veth/cgroup。
  该现场不证明运行时死锁，也不证明延长等待后会成功；必须在新候选上保留八路并发、
  Ready、唯一 IP、conflict/replay 和零残留断言，用独立有界 correctness 等待预算重跑。
  不改变生产默认值、加入重试或把本轮耗时作为性能门。诊断见该 run 的
  `host/failure-diagnosis.json` 和 `host/failed-state-observation.json`。
- 第四轮 VM 已正常关闭（runner exit 0），子盘结构检查通过，失败子盘和 sealed phase
  保留。当时前三个未执行子场景和 evaluation 仍待验证，M4C 仍为 Implemented。

- 测试预算候选 `a218f3191255a115a39d372a4a0b4876b5a43dd0` 对应源快照
  `formal/source-snapshots/20260907t031205z`。第五轮
  `m4c-a218f31-20260907t031218z` 的九项 clean-clone gate、工具链 smoke 与 guest
  prepare 均通过；真实 rootful 的前五个子场景通过，包含八路并发、foreign replacement
  和十二次创建/清理。最后的 firewall fault/rollback/replay 子场景失败，suite 退出 1。
- 注入点和 rollback cause 正确，七个 inverse 均已持久化为 started/succeeded；独立
  cleanup inventory 退出 0。但最终复核 network receipt 时，Linux HostOps 仍要求进入
  已经按逆序停止的 keeper namespace，导致 observation unavailable，operation 卡在
  running/rollback，未发布 durable failed 终态。必须补足强 namespace 缺失证据与独立
  host 网络缺失读回，不能仅改变 fault 场景期望错误或跳过最终复核。
  完整现场在该 run 的 `host/firewall-fault-state.json` 与 `host/failure-diagnosis.json`。
- 第五轮 VM 已正常关闭（runner exit 0、子盘结构检查通过），sealed phase 与磁盘保留。
  该轮没有通过完整 rootful gate，也没有启动 evaluation；当时 M4C 仍为 Implemented。

- 第六轮候选 `3dabc377a70dfc147e58ddac9a1b7ce05b47d84c`，run
  `m4c-3dabc37-20260907t033345z`：九项 clean-clone gate 退出 0；Ubuntu 24.04.4、
  Linux `6.8.0-138-generic`、Go 1.22.2 的两台独立 fresh KVM VM 构建身份一致，
  `vcs.modified=false`。correctness preflight 和完整 rootful suite 退出 0，六个子场景
  全部通过且无 skip，包括 late firewall fault 的逆序回滚与精确重放。
- 独立 evaluation VM 的 cold/warm 命令、daemon shutdown 与清理均退出 0。两份 raw-v8
  分别保留 7/11 个完整 operation，warm 含一个 warmup Attempt；每份只有一个正式
  样本，`baseline_eligible=false`、`evidence_quality="debug"`，没有性能结论。
  冻结 toolkit 的端口占用、caller duration/生命周期事件及必需 cleanup 快照检查由
  已封存补充脚本闭合，26/10/7 项 fixture 和真实证据校验均退出 0。
- 两个 runner 正常退出 0，retained child/backing 检查通过，golden/base 身份不变；
  host90 完成总证据封存。summary SHA-256 为
  `21c0e878a8264ac484c888ebfb671499130b2656087fdc5725efa4b1c1868f2f`，manifest SHA-256 为
  `d22581e0925df707d7c504fb33c163cd017b77d8dd524a9a1186cc16173369fb`。gate/raw 哈希、
  补充校验边界和证据根见 [M4C 正式记录](../integration/rootful/README.md#m4c-2026-09-07-正式验收记录)。
  前五轮失败现场保留，未并入成功样本。该结论不自动覆盖随后 M5 revision。
- M4C 封存后已进入 M5 首个安全增量：三字段 execution security、旧 nil 语义、
  FileStore v9 迁移、bundle v2 和固定 restricted policy 已有代码与普通测试；runtime
  接线和真实安全验收仍在推进。其余安全边界、流/PTY、Workspace、长期监督、恢复、
  压力与 Agent 组合验收仍是本任务未完成范围，不能以首个 slice 完成结束整体目标。

- M5 首轮候选 `a1fe77d6597ea43d9afc9b7be1868c91dca5e4ff`，run
  `m5s-a1fe77d-20260907t044030z`：九项 clean-clone 门与 guest prepare 通过；真实套件
  首个场景在 CreateContainer 的 init ready 阶段超时，未进入 workload 安全验证。
  失败证据显示 init launch 为 `release_authorized`、没有日志/control 就绪，keeper 和
  cgroup 残留；不能记为通过。根因是 pivot 前 `getpid()==1` 与继承宿主 proc 视图不一致，
  误读 VM init 的 cgroup。修复仅将自身观测改为 `/proc/self/cgroup`，保留严格 parser
  和 owner 验证，增加相互矛盾的 self/数字 PID fixture 回归。VM 已正常停机 exit 0，
  child/backing 检查通过；失败原始记录位于独立 m5-security evidence 树。
- 后续挂载、PTY、Workspace 和 LSM 的分期设计见
  [Agent 挂载与 Workspace 计划](agent-mounts-workspace-plan.md)；它是实施计划，不是已实现声明。
- M5 第二轮候选 `e5f78e30477f48c5cb3cc31655463e6c97c9b05a`，run
  `m5s-e5f78e3-20260907t050426z`：九项普通门及 prepare 通过；真实受限 exec 已执行，
  UID/GID、五组 capabilities、NNP、seccomp、三项 limits 和 PID1 proc 拒绝读回正确。
  探针随后以 91 退出，原始 workload.log 显示把 Go 1.22 netpoll 自建 wake pipe 误认
  为继承 FD。固定 Go 归档源码证实该版本使用非阻塞 pipe；不能据此放宽继承控制。
  已增加最终 exec-stop、用户 runtime 运行前的 FD 0/1/2 唯一性检查，探针只接受
  CLOEXEC 的 eventpoll/eventfd 或一对同 inode、非阻塞、方向相反的 wake pipe，且在
  outcome 断言前记录原始输出。测试失败与不完整套件保留为失败，VM 正常停机 exit 0。
- M5 第三轮候选 `670eaf031ac331ee1f3023df24d64fc010d53f0a`，run
  `m5s-670eaf0-20260907t051823z`：九项普通门与 prepare 通过；首场景的实际 exec、
  策略读回、11 项拒绝、后代继承、FD 清单、stdout/stderr 与 exit 23 断言均通过。
  `finish` 随后错误要求 owners 目录为空，而生产删除行为保留经 owner 绑定的
  launch/config/terminal/log 历史文件；此处须修正测试，不能删除恢复诊断数据来迎合断言。
  四份 kernel residue 读回为空；test/phase 退出 1，cleanup 98 表示后四场景未运行、
  所需归档不完整，不能视为完整清理验收。VM 正常停机 exit 0，子盘检查通过并保留。
  失败 summary SHA-256 为 `b0299da9435d547ec4009747c0cab9f616c3cac96cf5aebc12e247910e1503cc`，
  manifest 为 `9cf6b01da2b959cfd09ffa4e936b8841f32e0ef31ca700c5e882fbacc53d5ef4`；
  evidence 树只读封存，无 PASS gate、M5 完成或性能结论。
- M5 第四轮候选 `f6a16a6bc0e48f98a40430e787137dd0a488b2f8`，run
  `m5s-f6a16a6-20260907t054851z`：九项普通门及 prepare 通过；首个策略/拒绝场景
  包括精确历史校验和活动资源清理全部 PASS，短受限 shell 的 exit 7 与清理也通过。
  第二个子测试随后在 invalid-security 的 GetContainer 检查失败：真实响应正确为
  `not_found`，但测试把 `pkg/client.RemoteError` 错认成客户端本地 `v1.Error`。
  缺失 executable 场景有同类 first/replay/new-start 断言，须一并修正并增加真实
  HTTP client 的非特权回归；不修改生产错误语义，不接受任意 error 替代具体结果。
  test/phase 退出 1；四份 kernel residue 读回为空，cleanup 98 对应未运行的
  `r5s/r5u` 归档缺失。VM 正常停机 exit 0，子盘及失败证据保留并只读封存。
  失败 summary SHA-256 为 `d5501d52123c1eb0b63d42944794762d824a560e6eaffafa65c3fe93a17ff533`，
  manifest 为 `ff40481c1a72a72888648cf9b153b4b5b9e04dc91dc85bf293b8e31990337669`。

- M5 第五轮候选 `17a09bbadb523578553baae2789bf1c0a96562f7`，run
  `m5s-17a09bb-20260907t060600z`：九项普通门、prepare、完整 rootful 测试、归档与
  cleanup、严格 host gate、正常停机及封存全部 exit 0。4 个子测试、5 个场景全执行，
  fail/skip 均为 0。固定 `restricted-v1` 增量在该 revision 为 Verified；完整 M5、
  hostile-code readiness 和 performance eligibility 均为 false。
  summary SHA-256 为 `bf86c5a69fa54ef4c6800e766721e4afed114e177fa6b5a685ad7e4e0a35cf88`，
  manifest 为 `c4da7b2d67a2dd86c1c6138f542d5f1d2d94e9197fd475ba95e2ae00455227fb`，
  gate 为 `2162e6673ba379f77d150893310b8f38e4ae60f651cf0e94edafe917c91a541d`。
  证据根、固定环境与边界见 [正式记录](../integration/rootful/README.md#m5-restricted-v1-2026-09-07-正式验收记录)。
  前四轮失败保持独立只读封存；该成功候选不含后续私有 devpts 改动。
- 私有 devpts 候选 `ed85f3ab691cfe15b4013aadc5bad37c7030c53c` 先进行同 revision
  安全回归，run `m5s-ed85f3a-20260907t062215z`。九项普通门与完整固定安全 VM 套件
  全部 exit 0，仍为 4 个子测试、5 个场景、零 fail/skip；严格 gate、活动资源清理、
  正常停机和只读封存通过，完整 manifest 复核 exit 0。
  summary SHA-256 为 `63639b4e7f28221375bda5a9db5d4ef4bac069351db2837708ec7296bcf959cc`，
  manifest 为 `ea6c7563c45312992e9b4a0641014deb9c1652c02f63be4406e9fe0237e2b30d`，
  gate 为 `e308eacc1167e38d9501907c76707cc3bd34b8f9823f68bd3476a752134dd5d3`。
  证据根为 `/home/steven/Documents/mydocker-acceptance/m5-security/evidence/ed85f3ab691cfe15b4013aadc5bad37c7030c53c/m5s-ed85f3a-20260907t062215z`。
  这只验证相同候选的安全回归，不能据此更新 A 为 Verified。
- 随后的 devpts run `m5d-ed85f3a-20260907t063517z` 首个 Start 失败：降权后的
  bootstrap 读取 `/proc/16/status` 得到 permission denied，终态 `start_unknown`；
  其余两个子测试未运行。十项普通门/prepare 通过，六项清理读回为空，正常停机 exit 0，
  失败证据只读封存。summary SHA `b6d13849f0867f5a4ca1e525ea141f2f2a682b12c311968e7daeac9794e50101`，
  manifest SHA `07b1a2d80d4da37c87a0c4c283dd2af1252106b52bb5eefb7d328ddc075dc048`。
  原 upper 0700 的可见根权限问题正在通过 fresh snapshot/mount v2 修复；旧 v1 不原地改变。
  只有新候选完整重跑后才能更新 A 状态。
- A 根权限修复候选 `e67a4a3fdb9d2050576fe03eddf510ae9edf3f63` 已在全新 KVM run
  `m5d-e67a4a3-20260907t074021z` 通过十项普通门、三个真实子测试/五 Attempts，
  无 fail/skip；清理、严格 gate、正常停机、封存及最终复核均 exit 0。
  summary SHA `954bd6e6a39490cc6c18d0f36daa52f22b6a8a1d9794cd5bae1142c85aa45613`，
  manifest SHA `41ccfc62043cc20d0b2e84e0159388d26ee933fc2690147f7c8ec4883b3f272f`，
  gate SHA `3fb90a5aaf45249ba4a126be0aba9d69ccb40b47435aaa8cfca867d3e1da6b3a`。
  scope 仅 private-devpts-v1；该候选不含日志完成增量，也不代表完整 M5 或 hostile readiness。
- 日志完成增量已接通 logstore schema-2 footer、shim 的 terminal/seal 顺序、原始 init
  authority 查询，以及 daemon/server/client 的 `logs.completion` rev1。普通测试、全仓
  race/vet 通过；新的四场景 rootful suite 与二进制/零输出/恢复/删除边界 fixture 已完成，
  真实 VM 门尚未运行。completion 与 Wait/outcome 分离，不改变旧分页 wire 或重写原始日志；
  scope 仍不含 command stream、quota、长期 stress 或完整 Agent readiness。


## 后续安全实现笔记（M5 实施中）

**状态：M5 In progress；首个固定安全增量已在指定 revision Verified。** 以下保留其设计约束。API、
state v9、bundle v2 与固定策略已进入开发工作树，具体实现进度以上方当前记录为准；
每轮 M4C candidate 均在独立 checkout 中冻结，具体 revision 见上方记录。
第一个安全增量应交付真正执行并可恢复的非 root profile，而不是只增加 API 字段；
它也不能代替上表的完整 Agent readiness 目标。

### 首个增量与代码路径

建议从固定、带版本的内建 execution profile 开始，明确 numeric UID/GID、空 supplementary
groups、清空全部 capability sets、`no_new_privs`、seccomp 和进程 rlimits。profile 不接受
任意宿主路径、任意 BPF 或自由 capability 授权。未知/不支持策略在 workload exec 前失败
关闭。OCI `User` 可先实现明确的 numeric 形式；名称解析不得借用宿主 `/etc/passwd`。

| 路径 | 实现时必须闭合的契约 |
| --- | --- |
| `api/runtime/v1/{types,validation,response_validation}.go` → `internal/daemon/projection.go` → `internal/domain/process.go` | 请求/响应、验证、Clone 和 nil/显式值语义一致；不得只保存字段而不执行 |
| `internal/lifecycle/coordinator.go` 与 `internal/state/rollback_proof.go` | 两处 create fingerprint、spec identity 和 rollback proof 同时覆盖安全请求；旧 replay 不漂移 |
| `internal/filesystem/provider_linux.go` → `internal/bundle/{types,merge,builder}.go` | ResolveProcess 与 bundle 使用相同的最终身份/profile，绑定 checksum；不静默忽略镜像 User |
| `internal/slim/{launcher_linux,launcher_journal}.go` → `internal/shim/config.go` → `internal/shim/child_linux.go` | immutable launch intent 绑定最终策略；重新连接不按最新默认值改变旧 Attempt |
| `internal/shim/rootfs.go` → `internal/isolation/rootfs.go`；`internal/cgroupv2` | proc/dev/profile 输入进入版本化 rootfs 请求与 configuration digest；后代始终继承 Attempt cgroup |

### 执行、描述符与实际读回

现有 `OSChildRunner` 直接 `exec.Command`，Go `SysProcAttr` 没有通用的 seccomp/NNP/rlimit
hook。可在现有 `mydocker-shim` 中增加内部 workload-bootstrap 模式，由专用子进程接收
私有结构化 config FD，使用固定受信 bootstrap environment，再降权和最终 `execve`；
不在长驻 PID 1 的普通 goroutine 中改变其安全状态，也不增加第四个 runtime 程序。

- bootstrap 必须验证 owner/profile，父进程捕获强身份后才释放 gate。用明确 ready/error
  消息及 CLOEXEC 错误管道区分 helper 启动与最终 workload exec；helper Start 成功不能
  直接发布 Running。未解释的退出、握手丢失或 exec 后清理失败仍须保留 unknown 语义。
- syscall/readback 任一步失败都阻止 workload，不回退为 root 或 unconfined。Go 的线程
  限制、最终 exec 所在线程、seccomp TSYNC 和 exec 失败后的安全退出都要单独验证。
  seccomp 必须校验 syscall architecture，且不能单独被描述为完整 sandbox。
  依据见 [Linux seccomp 文档](https://docs.kernel.org/userspace-api/seccomp_filter.html)。
- 对真正运行的 workload 读回 UID/GID/groups、全部 capability sets、NNP、seccomp 与
  rlimits，并验证 fork/exec 后继承。特别验证 `RLIMIT_NOFILE` 未被 Go exec 路径恢复为
  cached 初始值；配置文件和 bootstrap 的预期值不是实际读回。`RLIMIT_FSIZE` 不等于
  disk/inode 总量 quota，`RLIMIT_NPROC` 不替代 Attempt pids cgroup。
- `cmd/mydocker-shim/retained_artifacts_linux.go` 的 owner-directory FD，以及 log/control/
  terminal descriptor 支撑跨 pivot 恢复。CLOEXEC 只防直接继承，不能阻止当前 root
  workload 经 `/proc/1/fd` 访问它们。必须同时降权、清空能力、限制 proc/LSM，并证明
  workload 无法访问 wrapper 的 fd/root/mem/environ、宿主 artifact/socket 或 cgroup FD。
- 后续 devpts 使用每 Attempt 独立 mount、正确 ptmx 权限与 PTY pair 上限，并绑定
  receipt/逆序清理；仅存在 `/dev/tty` 不代表支持 PTY。配置依据见
  [Linux devpts 文档](https://docs.kernel.org/filesystems/devpts.html)。

### 最终 exec 的肯定证据（restricted-v1 已通过指定 revision 验收）

当前实现位于 `internal/shim/workload_{runner,trace,bootstrap}_linux_amd64.go`；
`cmd/mydocker-shim` 在 pivot 前选择 runner，并在内部 bootstrap 模式锁定初始线程。
可信 shim 必须为 root-owned static ELF，配置经完整 JSON 校验和不可执行 sealed memfd
传递，stdin 使用显式 EOF pipe。普通测试使用 fake tracer/syscall、独立 BPF 解释器和
非特权 memfd；新 VM 工具链位于独立的 `mydocker-acceptance/m5-security/toolkit`，只对
首个受限增量签发证据，不能把旧 M4C 验收沿用为本轮安全通过。
该执行链路已随 `17a09bb` 的 R5 固定安全套件通过；具体边界见上方当前记录，
后续 snapshot/devpts/log completion 仍须各自验证。

`Wrapper.Release` 已在 `ChildRunner.Start` 返回 Child 后才发布 Running，因此应保留该
位置，让 restricted runner 等到最终 workload exec 的肯定证据。launch journal 的 ready
只证明 PID 1 wrapper 就绪；bootstrap ready 或 CLOEXEC 错误管道 EOF 都不能代替
exec 成功，因为 helper 被 SIGKILL、seccomp kill 或异常退出也会产生 EOF。

首个实现可验证短暂 `PTRACE_O_TRACEEXEC` exec-stop：专用 locked tracer worker 独占
helper fork、ptrace、wait 和 detach；clone-time pidfd、可信 executable、Attempt cgroup
与 owner 验证完成后才释放 gate。bootstrap 在内部模式的条件 `init()` 中锁定启动线程并
要求 TID 等于 PID，确保被追踪的 leader 执行最终 exec。收到最终 exec-stop 后读取实际
UID/GID/groups、capability、NNP、seccomp 和 rlimits，通过后 detach，再返回 Child。
该方案必须在专用 VM 验证，不能仅凭源码推导宣称安全 profile 已实现。

- pivot 前保留可信 shim executable FD，以私有、不可变结构化 config FD 启动内部
  bootstrap，不在 workload rootfs 中按同名路径查找可信代码，不增加第四个二进制。
- tracer 若消费了 terminal status，必须把 WaitStatus 交给唯一 direct-child wait
  边界；不能再竞争调用 `command.Wait`，也不能把 ECHILD 当成功。Child.Wait 仍负责
  输出与后代清理。立即退出 workload 必须获得准确 outcome。
- 错误区分为已证明未 exec、已证明 exec、以及 exec 未知；每类还要区分进程树已清空
  与无法证明清空。握手丢失但已 quiescent 需要明确的 exec-unknown 分类，不能冒充
  ExecutedChildStartError；未证明清空仍保留 unavailable，禁止重复启动 workload。
- 已只读核验正式 Go 1.22.2 归档（SHA-256 `5901c52b7a78002aeff14a21f93e0f064f74ce1360fce51c6ee68cd471216a17`）：
  `syscall.Setrlimit` 成功后才清空 NOFILE cache；Exec 在 cache 非空时会恢复旧值，
  Go runtime 初始化会把 soft 提到 hard。必须成功调用 `unix.Setrlimit`，同时收紧
  soft/hard 并读回；raw prlimit 后直接 unix.Exec 不满足该契约。Go 1.22.2 支持
  Ptrace 与 clone-time PidFD 组合，仍需锁定父 tracer 线程并检查返回的实际 pidfd。

### 版本、迁移与恢复

- FileStore 建议升为 v9。v1–v8 拒绝新增 security vocabulary（包括显式 null），验证
  历史 checksum 后再迁移；旧 nil profile 保留原不受限语义、fingerprint 和 binding，
  绝不能被迁移成“已加固”。新的安全 admission 不应阻断旧对象查询、Kill/Delete 和
  经过身份验证的恢复；未知或不一致策略仍失败关闭。
- 安全 bundle 建议使用 v2；保留 v1 的原 checksum 验证与恢复/清理路径，不原地改写
  已由 init 消费的 bundle。未知版本拒绝，策略 digest 必须进入实际 bundle 证据。
- RuntimeConfig 独立升为 v2，不直接提升当前 config/control/terminal 共用的
  `shim.SchemaVersion`。保留旧 v1 config 的准确 digest 和旧运行中 shim 的控制/终态
  读取能力。rootfs 安全字段须单独定义请求版本或配套 control 升级，不能重新解释旧
  `ConfigurationSHA256`。任何现场协议迁移都须验证旧 Attempt 的回收与 daemon reopen。

### 原进程身份缺失与 namespace 销毁的区别

只读复核发现，现有 `ProcessEvidencePresent` 在当前证据与持久 tuple 不相同时返回
false；tuple 包含 executable/cgroup，故这也可能表示原 authority 漂移，而不只是原
PID 已退出。`InspectNamespace` 的 Absent 不能单独证明所有外部引用的 netns 已销毁。
M4C rollback 的收尾必须同时依赖已验证的 network inverse/释放记录以及新的宿主
接口、firewall 缺失读回；不得为通过该场景把普通错误或身份漂移泛化成物理资源不存在。
M5 的 runtime-loss、孤儿资源与 hostile-workload 故障矩阵还要验证该区别，避免丢弃仍需
诊断的资源事实；本笔记不是这些恢复场景已经通过的声明。

### Executor 与 command 的 LSM 边界仍待验证

非 root Executor 与同 UID command 不会因 capdrop 或目录 mode 自动隔离；不应为方便
切换身份而给 Executor 普遍 `CAP_SETUID`。在完整 Agent profile 放行前，必须选定并验证
command 无法 ptrace/signal Executor、读其环境/私有文件或获取控制身份的内核边界。

可验证固定 AppArmor executor/command profile 的单向 transition、enforcing 状态、策略
身份及 NNP 相容性；也可选择要求明确 Landlock ABI 的不可逆 command 子域，结合
seccomp。Landlock ABI 6 才有 signal/abstract Unix socket scope；较旧 ABI 不提供这些
保证，预先打开的 FD 也不会自动失效。pathname Unix socket、TCP 控制认证与私有文件
仍需分别验证，不以“LSM available”替代安全门。依据见
[AppArmor transition 文档](https://apparmor-documentation-c38b15.gitlab.io/documentation/in-depth/profiles/core-policy-reference/)
与 [Linux Landlock 文档](https://docs.kernel.org/userspace-api/landlock.html)。

建议顺序为：完整非 root bootstrap/profile → proc/device/LSM 与 command 子域 →
devpts/交互 → Workspace 与 disk/inode/I/O/output/wall-time 强制 → 外部最小 Executor
组合验收。每一步都要保留 schema/fault 测试和专用 VM 的实际执行证据；只完成其中一步
不得提前宣称 M5 完成或已经可以运行敌对 Agent 代码。
