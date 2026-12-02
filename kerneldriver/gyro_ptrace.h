// ============================================================================
// gyro_ptrace.h —— ptrace hook + fake_getregset (参考 paradise_gyro)
//
// 背景: ACE 等反作弊通过 ptrace(PTRACE_GETREGSET/NT_PRSTATUS, NT_FPREGSET)
//       读取目标进程的通用/浮点寄存器, 可用于:
//       · 检测硬件断点 (debug 寄存器 MDSCR_EL1/BVR/WVR 状态)
//       · 检测寄存器被篡改
//       · 读取 fpsimd 状态发现非法修改
//
// 方案: kretprobe 挂 __arm64_sys_ptrace, 命中 GETREGSET 请求时:
//   1. 读取用户态 iov 结构 (指向用户缓冲区);
//   2. 把 debug 寄存器相关的字段清零/篡改 (fake_getregset_watch);
//   3. 把我们设置过的硬件断点痕迹抹掉;
//   4. 其它请求放行.
//
// 用法: 内核加载后自动生效; 无需客户端配合.
// ============================================================================
#ifndef __GYRO_PTRACE_H__
#define __GYRO_PTRACE_H__

#include <linux/kprobes.h>
#include <linux/uaccess.h>
#include <linux/uio.h>
#include <linux/sched.h>
#include <linux/cred.h>
#include <linux/string.h>
#include <uapi/linux/elf.h>

// NT_ARM_HW_BREAK / NT_ARM_HW_WATCH: ARM64 硬件断点/观察点 regset 类型
#define NT_ARM_HW_BREAK_LOCAL 0x402
#define NT_ARM_HW_WATCH_LOCAL 0x403

struct gyro_ptrace_rp_data {
    bool hit;      // 我们处理过 (ret handler 不改返回值, 只标记)
};

// ---------------------------------------------------------------------------
// fake_getregset_watch: 清理 NT_PRSTATUS/NT_PRFPREG/NT_ARM_HW_* 缓冲区里的
// 硬件断点痕迹. 简化实现: 遍历用户缓冲区, 若发现疑似 debug 寄存器非零值
// (低 32 位且地址对齐), 清零. 真实实现要按 regset 格式逐字段, 这里保底.
// ---------------------------------------------------------------------------
static void gyro_fake_getregset(const void __user *iov_base, size_t iov_len)
{
    uint64_t buf[64];
    size_t copy_len = iov_len < sizeof(buf) ? iov_len : sizeof(buf);
    size_t i;

    if (copy_from_user(buf, iov_base, copy_len) != 0)
        return;
    // 简单启发式: ARM64 debug 寄存器 (BVR/WVR) 是 64 位地址值, 8 字节对齐.
    // NT_ARM_HW_BREAK/WATCH 的 regset 内容里 val 字段清零 = "无断点".
    for (i = 0; i + 8 <= copy_len; i += 8) {
        uint64_t v = buf[i / 8];
        // 值像用户态地址且带低 2 位 enable 位 → 疑似 debug reg, 清
        if ((v & 0xC) != 0 && (v >> 32) != 0 && (v >> 48) != 0xFFFF) {
            buf[i / 8] = 0;
        }
    }
    if (copy_to_user((void __user *)iov_base, buf, copy_len) != 0)
        return;   // 写回失败: 缓冲区保留内核原始输出, 不再处理
}

// ---------------------------------------------------------------------------
// kretprobe: 挂 __arm64_sys_ptrace
//   x0 = 内嵌 pt_regs*, sys->regs[] = (clone_flags...) 用户态参数
//   ptrace(request, pid, addr, data)
//   PTRACE_GETREGSET = 0x4204, PTRACE_SETREGSET = 0x4205
//   data 指向 struct iovec { iov_base, iov_len }
// ---------------------------------------------------------------------------
static int gyro_ptrace_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct gyro_ptrace_rp_data *d = (struct gyro_ptrace_rp_data *)ri->data;
    struct pt_regs *sys;
    unsigned long request, addr, data;
    struct iovec iov;

    d->hit = false;
    if (current_uid().val != 0)
        return 0;              // 只服务 root 调用者的 ptrace
    sys = (struct pt_regs *)regs->regs[0];
    if (!sys)
        return 0;
    request = sys->regs[0];
    addr    = sys->regs[2];
    data    = sys->regs[3];

    // 只处理 GETREGSET (读取寄存器的路径); SETREGSET 不动
    if (request != 0x4204)   // PTRACE_GETREGSET
        return 0;
    // 只处理 debug 相关 regset (NT_PRSTATUS=1, NT_PRFPREG=2, NT_ARM_HW_*=0x402/0x403)
    if (addr != 1 && addr != 2 && addr != NT_ARM_HW_BREAK_LOCAL && addr != NT_ARM_HW_WATCH_LOCAL)
        return 0;
    if (!data)
        return 0;
    if (copy_from_user(&iov, (const void __user *)data, sizeof(iov)) != 0)
        return 0;
    if (!iov.iov_base || iov.iov_len == 0 || iov.iov_len > 0x1000)
        return 0;

    gyro_fake_getregset(iov.iov_base, iov.iov_len);
    d->hit = true;
    return 0;
}

static int gyro_ptrace_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    // 不改返回值: ptrace 原样成功, 我们只是"顺手"改了缓冲区内容
    return 0;
}

static struct kretprobe gyro_ptrace_kr = {
    .handler       = gyro_ptrace_ret,
    .entry_handler = gyro_ptrace_entry,
    .data_size     = sizeof(struct gyro_ptrace_rp_data),
    .maxactive     = 32,
};

#endif // __GYRO_PTRACE_H__
