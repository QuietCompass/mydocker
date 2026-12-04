# 当前版本启动说明

启动链路是 `mydocker CLI / pkg/client -> mydockerd -> mydocker-shim -> workload`。
需要手动启动的服务只有 `mydockerd`；shim 由 daemon 管理。上层负责调度和日志转写的
Agent Runtime 需要另行实现，通过公共 API 或 `pkg/client` 调用本引擎；当前没有
`mydocker-runtime` 启动命令。

以下是当前开发版本的最小受信 workload 演示，使用 `network=none` 和 prepared-rootfs。
M5 尚未完成；真实执行只能放在专用、可销毁的 Linux VM 中。不要在普通开发主机上
执行后面的 rootful 步骤，也不要据此运行不受信的模型生成代码。

## 1. 编译三个程序

需要 Linux/amd64 和 Go 1.22 或更高版本；当前正式验收采用 Ubuntu 24.04 amd64 KVM 和
Go 1.22.2。普通开发主机可执行以下非特权命令：

```bash
cd /home/steven/Documents/mydocker
mkdir -p "$HOME/mydocker-bin"
go mod verify
CGO_ENABLED=0 go build -o "$HOME/mydocker-bin/mydocker" ./cmd/mydocker
CGO_ENABLED=0 go build -o "$HOME/mydocker-bin/mydockerd" ./cmd/mydockerd
CGO_ENABLED=0 go build -o "$HOME/mydocker-bin/mydocker-shim" ./cmd/mydocker-shim
```

当前 `restricted-v1` bootstrap 要求 Linux/amd64 的静态 shim，会拒绝带 `PT_INTERP`
动态解释器的 shim。这里统一用 `CGO_ENABLED=0` 构建三个程序；workload 本身是否需要
动态链接器则由 rootfs 内容决定。

三个程序应来自同一份源码。`go build ./cmd/...` 只检查多个 package 能否构建，
不会在当前目录留下这三个可执行文件。把以上三个文件复制到 VM；后面的命令假设
已安装到 VM 内的 `/mrt/bin/`，由 root 拥有，权限为 `0755`。

## 2. 准备一次性 VM

由该 VM 的准备流程完成以下条件；完整 opt-in 和只读 preflight 说明见
[rootful 验收环境](../integration/rootful/README.md#一次性-vm-准备)：

- 使用支持项目 namespace、pidfd、clone3 和 cgroup v2 能力的独立 Linux VM。
- 创建 root-owned、`0700` 的 `/mrt`、`/mrt/state`、`/mrt/api` 和 `/mrt/r`。
  使用短 runtime 路径，避免超过 Linux Unix socket 路径长度限制。
- 准备 root-owned、独占、可写且非 symlink 的 `/mrt/rootfs`；根目录权限为 `0755`，
  至少提供可执行的 `/bin/echo` 和普通文件 `/etc/resolv.conf`。例如使用受信的静态
  BusyBox rootfs；若使用动态 ELF，必须同时包含动态链接器及全部依赖库。
  此目录是容器根文件系统，不能指向宿主机 `/`。
- 在已委托 `cpu memory pids` controllers 的父层级下创建专用 cgroup
  `/sys/fs/cgroup/mydocker-rootful-test-demo`；初次启动前确认它没有子 cgroup，且
  `cgroup.procs` 为空、`cgroup.controllers` 包含这三个 controller。
- 完成文档要求的只读 preflight。不能用在普通宿主机创建同名目录的方式替代隔离 VM。

首次试跑使用全新路径。已有状态目录应按原配置恢复，不能通过删除 state 文件绕过错误。
使用镜像模式时，已有 image/runtime 存储必须保留完整固定目录；当前 daemon 会拒绝
不完整布局。首次初始化的 I/O 中断和 reboot 后丢失临时布局的自动重建仍待完成。

## 3. 在 VM 中启动 daemon

以下及后续命令都在准备好的 VM 中，以 root 身份运行。保持这个终端打开：

```bash
/mrt/bin/mydockerd \
  --state /mrt/state/state.json \
  --runtime-root /mrt/r \
  --socket /mrt/api/mydockerd.sock \
  --cgroup-root /sys/fs/cgroup/mydocker-rootful-test-demo \
  --shim /mrt/bin/mydocker-shim \
  --prepared-rootfs demo-rootfs=/mrt/rootfs
```

daemon 会先检查能力并恢复状态，再提供 UDS API。另开一个 VM 终端，确认服务可用：

```bash
/mrt/bin/mydocker --socket /mrt/api/mydockerd.sock sandbox list
```

全新状态应返回没有 Sandbox 的 JSON 列表。CLI 不会自动启动 daemon；连接失败时，
先查看 daemon 终端的具体错误和 socket 路径。

## 4. 创建 Sandbox 并执行一次命令

在 VM 的 `/mrt` 中保存以下两个 JSON 文件。每次独立演示使用新的资源 ID；
传输重试则保持原 operation ID 和原请求体。

`/mrt/sandbox.json`：

```json
{
  "sandbox_id": "sandbox-demo",
  "spec": {
    "network": { "mode": "none" },
    "resources": { "requests": {}, "limits": {} }
  }
}
```

这里的空 `limits` 表示本引擎不另设 CPU 和内存硬上限，进程数默认限制为 `1024`；
执行仍受 VM 及上级 cgroup 的资源约束。

`/mrt/container.json`：

```json
{
  "container_id": "container-demo",
  "attempt_id": "attempt-demo",
  "process": {
    "argv": ["/bin/echo", "hello from mydocker"],
    "working_directory": "/"
  },
  "rootfs": "demo-rootfs"
}
```

此最小示例沿用 M3 的受信 root workload，未设置 security profile。当前开发版本另有
显式的 `process.security = {"profile":"restricted-v1","uid":65532,"gid":65532}`
增量；其环境要求和已验证范围见
[隔离与资源](features/isolation-resources.md)，它不代表整体 hostile-workload 边界完成。

```bash
/mrt/bin/mydocker --socket /mrt/api/mydockerd.sock \
  --operation-id op-demo-sandbox-001 sandbox create --input /mrt/sandbox.json

/mrt/bin/mydocker --socket /mrt/api/mydockerd.sock \
  --operation-id op-demo-container-001 container create \
  --input /mrt/container.json sandbox-demo

/mrt/bin/mydocker --socket /mrt/api/mydockerd.sock \
  --operation-id op-demo-start-001 container start container-demo

/mrt/bin/mydocker --socket /mrt/api/mydockerd.sock container get container-demo

/mrt/bin/mydocker --socket /mrt/api/mydockerd.sock \
  logs --attempt-id attempt-demo --limit 100 container-demo
```

短命令可能很快进入 `stopped`；这不等于启动失败，应同时检查 terminal outcome。
日志接口返回带身份和游标的 JSON；原始字节字段按 API 的编码返回，CLI 当前不是交互终端。
若后台终态尚未持久化，可以再次执行只读 `container get`。

确认 Container 已停止并取得需要的日志后，按顺序清理：

```bash
/mrt/bin/mydocker --socket /mrt/api/mydockerd.sock \
  --operation-id op-demo-delete-container-001 container delete container-demo
/mrt/bin/mydocker --socket /mrt/api/mydockerd.sock \
  --operation-id op-demo-stop-sandbox-001 sandbox stop sandbox-demo
/mrt/bin/mydocker --socket /mrt/api/mydockerd.sock \
  --operation-id op-demo-delete-sandbox-001 sandbox delete sandbox-demo
```

随后在 daemon 终端按 Ctrl-C，让 daemon 正常关闭。关闭 daemon 本身不是清理 workload
的替代操作；保留状态与原运行参数可用于后续恢复。

## 5. 接入上层 Agent Runtime

上层通过 `pkg/client` 或版本化 `/v1` UDS API 调用生命周期和原始日志接口。
调度、命令会话和日志转写由上层实现。当前 `capabilities`、exact-Attempt wait 和日志
completion 有 API/client 接口，但尚未增加同名 CLI 子命令；独立 Workspace 的公共
API 与 RW/RO 挂载增量已在指定 revision 验收，完整配额、故障和 reboot 门仍待完成，见
[正式记录](../integration/rootful/README.md#m5-workspace-attachment-2026-09-08-正式验收记录)。

需要镜像启动时，配置 `--image-root` 和 `--oci-layout`，导入本地 OCI Image Layout，
再用不可变 `image_digest` 创建 Container；具体 JSON 见
[README 镜像操作](../README.md#当前如何构建和操作)。当前没有 registry pull 或 Dockerfile build 命令。

本说明按当前 CLI、daemon flags 和公共请求结构核对；新增说明本身没有触发特权运行，
不构成当前完整工作树的新一轮 rootful 验收。
