# NACRE Modifications to Linux 6.12 (`linux`)

本仓库基于 **Linux 6.12**（上游基线提交 `adc218676eef`）扩展，作为 **NACRE** 架构中运行于 `S` 特权域（`A=0, priv=S`）的宿主机内核。在 NACRE 信任模型中，Linux 负责完整的调度、文件系统（VFS）、网络协议栈、VMA 会计与内存分配，但**不属于**机密性 **TCB（Trusted Computing Base）**——任何机密容器私有页与执行现场均受硬件 `hidden A`、2-bit PFN bitmap 与 M-mode Monitor 强制隔离。

主集成仓库与完整规范见：[NaTiveCoCo/nacc_boom](https://github.com/NaTiveCoCo/nacc_boom)（硬件规范：`specs/hardware/a-mode-privilege-model/hw_design.md`；系统导读：`docs/paper-architecture-brief.md`；全栈改造索引：`docs/modifications.md`）。

---

## 1. 定位与改动概览

- **上游基线**：Linux 6.12（`adc218676eef`）
- **改动规模**：共涉及 **97 个实质性源码文件**（**18 个新增 `nacre_*` 核心文件**占 `58.4%`，`+3,081 SLOC`；**79 个上游文件最小挂接点**占 `41.6%`，`+2,194 / -168 SLOC`；总计净增 **`+5,107 SLOC`**，不足 Linux 6.12 源码总量的 **`0.02%`**，其中 **`65.9%`** 集中在 `arch/riscv/`）。
- **六大改造子系统**：
  1. **世界切换门与 Bounce Buffer（`nacre_gate`）**：实现 `AS_ECALL`（cause `24`）入口与 `SRET(SPA=1)` 切入 `AS` 域的世界门（`nacre_gate.{c,S}`、`nacre_entry.S`、`nacre_exit.S`）、跨世界通信缓冲区（`nacre_buffer.c`），以及进程切换时的 `SPA` / Grant 抢占保存与恢复钩子（`arch/riscv/include/asm/switch_to.h`、`kernel/sched/core.c`）。
  2. **机密容器注册与进程生命周期**：新增系统调用 **`SYS_nacre_register`（256 号）**（供 `runc` 在 `io.nacre.register=true` 时触发），并在 `fork` / `clone` / `vfork` / `exec` / `exit` 与信号路径挂接 `NACRE_CONTAINER_ADMIT`、任务绑定/解绑与异步信号转发（`nacre_registration.c`、`nacre_fork.c`、`nacre_signal.c`、`fs/exec.c`、`kernel/{fork,exit}.c`）。
  3. **受保护页表页（PTP）、COW 与批量回收**：通过 `PG_nacre` 页标记与 `nacre_ptp.c` / `nacre_private.c` 协同 M-mode Monitor 管理 `ROOT_L0` 内核半表与受保护页表生命周期；在 `fork` 与 `munmap`/`exit` 热路径引入按页对齐的 per-CPU batch buffer，支持父进程 COW 只读保护批处理与稀疏 `pte_none` 跳空 `zap` 批处理（`mm/memory.c`、`arch/riscv/mm/nacre_ptp.c`）。
  4. **字节级 `I/O Grant Window` 与精确边界 `uaccess`**：在 `arch/riscv/lib/uaccess.S` 与 `arch/riscv/mm/nacre_uaccess.c` 中实现与硬件 `I/O Grant Window` 精确对齐的 shift-copy，避免传统字对齐预读越出单向 Grant 窗口边界，同时支持受限字符串读取描述符与无 Grant 时的 bounce-buffer 回退路径。
  5. **受保护共享内存、Futex 与 vDSO 适配**：提供受保护共享内存管理（`mm/nacre_shmem.c`、`include/linux/nacre_shmem.h`）、`nacre_futex.c` 跨世界 futex 辅助以及 `arch/riscv/kernel/vdso.c` 适配。
  6. **轻量内核子系统边界防护**：在 `mm/`、`fs/`、`kernel/`、`ipc/` 等少量路径加入对 `nacre_private` 进程的边界保护，避免内核直接解引用受硬件位图屏蔽的 `PRIVATE_DATA` 页。

---

## 2. 新增 NACRE 文件清单（18 个）

| 文件 | 核心职责 |
|---|---|
| `arch/riscv/include/asm/nacre.h` | NACRE 核心宏、受保护 VA 区间与 `uaccess` 状态辅助函数 |
| `arch/riscv/include/asm/nacre_ptp.h` | 受保护页表页（PTP）操作与批处理接口声明 |
| `arch/riscv/include/asm/nacre_registration.h` | 容器注册状态与 ABI 声明 |
| `arch/riscv/include/asm/nacre_signal_abi.h` | 与 AS Agent 共享的信号投递 ABI |
| `arch/riscv/kernel/nacre_gate.c`, `nacre_gate.S` | `S ↔ AS` 世界门、RPC 调度与 `I/O Grant` 抢占钩子 |
| `arch/riscv/kernel/nacre_entry.S`, `nacre_exit.S` | `AS_ECALL` 入口保存与 `SRET(SPA=1)` 返回汇编路径 |
| `arch/riscv/kernel/nacre_buffer.c` | 按需扩展的 `NORMAL` 跨世界通信缓冲区管理 |
| `arch/riscv/kernel/nacre_registration.c` | `SYS_nacre_register`（256）系统调用与容器初始化接入 |
| `arch/riscv/kernel/nacre_fork.c` | 受保护进程 `fork`/`clone`/`vfork`/`exec` 协同逻辑 |
| `arch/riscv/kernel/nacre_futex.c` | 私有页 futex 比较与唤醒桥接 |
| `arch/riscv/kernel/nacre_signal.c` | 受保护任务信号转发与 `sigreturn` 协同 |
| `arch/riscv/mm/nacre_private.c` | 私有数据页分配、COW 与生命周期辅助 |
| `arch/riscv/mm/nacre_ptp.c` | 受保护 PTP 分配/释放、per-CPU `fork`/`zap` 批处理与 M-mode SBI 交互 |
| `arch/riscv/mm/nacre_uaccess.c` | 跨世界 `uaccess` 路由、Grant 区间检查与边界控制 |
| `include/linux/nacre_shmem.h`, `mm/nacre_shmem.c` | 受保护共享内存对象管理 |

---

## 3. 查看完整 Diff 与配置

> **提示**：早期仓库导入曾将 `scripts/dtc/include-prefixes/` 等处的上游符号链接展开为普通文件（git `T` typechange）。查看实质性 NACRE 代码改动时，请使用 `--diff-filter=AM` 并排除符号链接展开目录：

```bash
# 查看实质性改动统计（约 101 个文件，+6,112 / -205 原始行）
git diff --diff-filter=AM --stat adc218676eef..HEAD \
  -- ':!scripts/dtc/include-prefixes' ':!*\[1\]*'

# 仅查看 arch/riscv 下的改动
git diff --diff-filter=AM --stat adc218676eef..HEAD -- arch/riscv
```

在 `nacc_boom` 中，Linux 内核由 FireMarshal workload 配置（`images/` 与 `configs/`）统一交叉编译并与 OpenSBI/Agent 打包为可启动镜像。

---

## 4. 分支与版本标签

- **`NACRE-porting`**（主开发分支）：完整 NACRE 内核实现，包含字节级 `I/O Grant Window` 精确边界 `uaccess.S`、显式 `NACRE_CONTAINER_ADMIT` 以及 page-aligned per-CPU `fork`/`zap` 批处理。
- **`m-bitmap-1b`**：1-bit 硬件位图对照基线（`M-Bitmap`，启用 `CONFIG_NACRE_SW_BASELINE=1`）对应的内核分支。
- **冻结 Tag**：`paper-submission-20261209` 与 `pre-csptw-u280-baseline-20261206`（Linux 侧指向同一提交 `eeb7070bf304`）。
