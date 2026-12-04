# 失败创建的精确回滚证明

## 目的

Container 创建可能在已经取得部分宿主资源后失败。资源按逆序回滚完成后，系统仍会保留
Stopped 的 Container/Attempt 历史，供调用方查询并重放原 operation。删除这段历史不能只
依赖空的 `HostResources`：空清单可能来自损坏、旧记录或错误迁移，而不等于本轮创建确实
完成了回滚。

FileStore schema v7 因此为每个 Container/Attempt 增加两类可选的持久证据：

- `CreateBinding` 绑定 Container ID、Attempt ID、原始 create operation ID、请求
  fingerprint 和不可变 spec digest；
- `FailedCreateRollbackProof` 绑定同一个 create operation、receipt journal digest、需要
  执行的 inverse 数量和失败原因。

这两个结构是状态存储内部的删除授权证据，不属于公共 API，也不能替代对实时宿主资源的
检查。

## 写入与删除不变量

新的 Container/Attempt 只能在同一事务中绑定一个处于 `persist_intent` 的原始 Container
create operation。新记录不得携带旧 proof，也不得从同名历史复制 binding。取得每一项宿主
资源前仍须先持久化对应 receipt 和 rollback descriptor。

创建失败时，协调器先完成并持久化全部可执行 inverse，再在一个状态事务中写入失败终态和
由该终态派生的 proof。缺失原始 binding 时，失败终态写入会以
`failed_precondition` 失败关闭；系统不会静默生成较弱的证明。

删除无宿主资源的失败创建历史时，事务会重新校验以下事实：

- binding、proof、Container、Attempt、operation、fingerprint 和 spec digest 完全一致；
- operation 是该 Container 的失败 create 终态，且失败原因与历史 condition 一致；
- receipt journal 中没有已采纳资源；
- 每个需要 inverse 的 receipt 都有唯一、已开始并成功的 rollback record；
- journal digest 和 actionable inverse 计数与 proof 一致。

任一事实缺失或冲突都拒绝删除。Operation retention 会固定仍被 proof 引用的原始 create
operation，直到对应 Container/Attempt 历史被合法删除。

## 旧 schema 迁移与恢复

读取 schema v1 至 v6 时，系统绝不追溯生成完成的 rollback proof。只有同时满足以下条件的
Creating 记录可以派生 `CreateBinding`：存在唯一且精确匹配 ID、目标、fingerprint 和 spec
的 active Container create operation；operation 已到达或越过 `persist_intent` barrier；记录
还没有已采纳的宿主资源。无法唯一证明这些事实时，FileStore 重开失败关闭，避免 daemon
基于猜测继续恢复。

旧 schema 中已经进入失败终态、但没有 v7 proof 的历史不会自动获得删除权限。这类记录仍可
查询，但删除保持失败关闭；当前需要操作者保留原状态并进行离线诊断，项目尚未提供自动修复
或状态重写命令。这个限制优先保护宿主资源不被误删。

## 验证范围

普通测试覆盖 proof 移植、同 ID/spec 重用、字段篡改、operation retention、跨重启读取、旧
schema active-create 迁移以及不可证明记录的失败关闭。真实 OverlayFS 获取后失败、逆序回滚、
daemon 重启和随后删除由一次性 KVM 中的 M4B rootful 故障场景验收。
