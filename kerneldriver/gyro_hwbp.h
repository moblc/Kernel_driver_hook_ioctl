// ============================================================================
// gyro_hwbp.h —— 硬件断点事件驱动锁值 (ARM64 5.10 修正版)
//
// 修正:
//   - perf_callback_t 不存在 → perf 溢出回调是 3参返回 int
//   - HW_BREAKPOINT_LEN_8 是 x86 宏 → arm64 bp_len 直接填字节数
//   - 回调上下文是异常(原子) → mutex 改 spinlock
//   - 直接解引用用户地址违反 arm64 PAN → 改 copy_to_user (异常上下文合法)
// ============================================================================
#ifndef __GYRO_HWBP_H__
#define __GYRO_HWBP_H__

#include <linux/perf_event.h>
#include <linux/hw_breakpoint.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/sched.h>
#include <linux/cred.h>
#include <linux/mm.h>
#include <linux/uaccess.h>
#include "gyro_kallsyms.h"

#define GYRO_HWBP_MAX 4

// register_user_hw_breakpoint(attr, triggered, context, tsk)
// kallsyms 拿地址后按此 ABI 调用 (回调参数用 void* 规避头文件原型差异)
typedef struct perf_event *(*gyro_reg_hwbp_t)(struct perf_event_attr *attr,
                                              void *triggered,
                                              void *context,
                                              struct task_struct *tsk);
typedef void (*gyro_unreg_hwbp_t)(struct perf_event *event);

struct gyro_hwbp_entry {
    bool                used;
    pid_t               pid;
    uintptr_t           addr;
    size_t              len;          // 4 或 8
    uint64_t            value;
    struct perf_event  *evt;
};

static struct gyro_hwbp_entry gyro_hwbp_tbl[GYRO_HWBP_MAX];
static DEFINE_SPINLOCK(gyro_hwbp_lock);
static gyro_reg_hwbp_t   gyro_reg_hwbp   = NULL;
static gyro_unreg_hwbp_t gyro_unreg_hwbp = NULL;

static int gyro_hwbp_init_syms(void)
{
    if (!gyro_ks_lookup)
        return -ENODEV;
    gyro_reg_hwbp   = (gyro_reg_hwbp_t)gyro_kallsyms_lookup("register_user_hw_breakpoint");
    gyro_unreg_hwbp = (gyro_unreg_hwbp_t)gyro_kallsyms_lookup("unregister_hw_breakpoint");
    if (!gyro_reg_hwbp || !gyro_unreg_hwbp)
        return -ENOENT;
    return 0;
}

// ---------------------------------------------------------------------------
// 溢出回调: 观察点命中(游戏写了目标地址) → 异常上下文同步重写期望值
//   签名 = perf_overflow_handler_t (3参, 返回 int)
//   上下文: 目标进程异常处理, 原子 → 只许 spinlock + copy_to_user(不睡眠)
// ---------------------------------------------------------------------------
static int gyro_hwbp_triggered(struct perf_event *evt,
                               struct perf_sample_data *data,
                               struct pt_regs *regs)
{
    struct gyro_hwbp_entry *e = NULL;
    unsigned long flags;
    int i;

    spin_lock_irqsave(&gyro_hwbp_lock, flags);
    for (i = 0; i < GYRO_HWBP_MAX; ++i) {
        if (gyro_hwbp_tbl[i].used && gyro_hwbp_tbl[i].evt == evt) {
            e = &gyro_hwbp_tbl[i];
            break;
        }
    }
    if (!e) {
        spin_unlock_irqrestore(&gyro_hwbp_lock, flags);
        return 0;
    }
    // PAN: 不能直接解引用用户地址; copy_to_user 在异常上下文合法且不睡眠
    // 写失败: 本轮放弃, 游戏下次写该地址时观察点再次触发重写
    if (e->len == 8) {
        if (copy_to_user((void __user *)e->addr, &e->value, 8))
            ;   // ignore: best-effort
    } else if (e->len == 4) {
        uint32_t v32 = (uint32_t)e->value;
        if (copy_to_user((void __user *)e->addr, &v32, 4))
            ;   // ignore: best-effort
    }
    spin_unlock_irqrestore(&gyro_hwbp_lock, flags);
    return 0;
}

static int gyro_hwbp_set(pid_t pid, uintptr_t addr, size_t len, uint64_t value)
{
    struct task_struct *task;
    struct perf_event_attr attr;
    struct gyro_hwbp_entry *slot = NULL;
    struct perf_event *evt;
    unsigned long flags;
    int i;

    if (len != 4 && len != 8)
        return -EINVAL;
    if (!gyro_reg_hwbp)
        return -ENODEV;

    spin_lock_irqsave(&gyro_hwbp_lock, flags);
    for (i = 0; i < GYRO_HWBP_MAX; ++i) {
        if (gyro_hwbp_tbl[i].used && gyro_hwbp_tbl[i].pid == pid &&
            gyro_hwbp_tbl[i].addr == addr) {
            gyro_hwbp_tbl[i].value = value;   // 已存在 → 只更新期望值
            spin_unlock_irqrestore(&gyro_hwbp_lock, flags);
            return 0;
        }
        if (!slot && !gyro_hwbp_tbl[i].used)
            slot = &gyro_hwbp_tbl[i];
    }
    if (!slot) {
        spin_unlock_irqrestore(&gyro_hwbp_lock, flags);
        return -ENOMEM;
    }

    task = pid_task(find_vpid(pid), PIDTYPE_PID);
    if (!task) {
        spin_unlock_irqrestore(&gyro_hwbp_lock, flags);
        return -ESRCH;
    }

    memset(&attr, 0, sizeof(attr));
    attr.type           = PERF_TYPE_BREAKPOINT;
    attr.size           = sizeof(attr);
    attr.bp_type        = HW_BREAKPOINT_W;      // 写触发
    attr.bp_addr        = addr;
    attr.bp_len         = len;                  // arm64: 直接字节数
    attr.disabled       = 0;
    attr.exclude_kernel = 1;                    // 只盯用户态写
    attr.exclude_hv     = 1;

    // register 分配 perf_event → 释放自旋锁后调用
    // (沿袭原项目在 kprobe 上下文做 ioremap 分配的先例, 5.10 GKI 实测可行)
    spin_unlock_irqrestore(&gyro_hwbp_lock, flags);
    evt = gyro_reg_hwbp(&attr, (void *)gyro_hwbp_triggered, NULL, task);
    if (IS_ERR(evt))
        return (int)PTR_ERR(evt);

    spin_lock_irqsave(&gyro_hwbp_lock, flags);
    slot->used  = true;
    slot->pid   = pid;
    slot->addr  = addr;
    slot->len   = len;
    slot->value = value;
    slot->evt   = evt;
    spin_unlock_irqrestore(&gyro_hwbp_lock, flags);
    return 0;
}

static int gyro_hwbp_del(pid_t pid, uintptr_t addr)
{
    int i, freed = 0;
    unsigned long flags;
    struct perf_event *evts[GYRO_HWBP_MAX];
    int nevts = 0;

    if (!gyro_unreg_hwbp)
        return -ENODEV;
    // unregister_hw_breakpoint 会等待回调完成 → 先摘表, 锁外调用
    spin_lock_irqsave(&gyro_hwbp_lock, flags);
    for (i = 0; i < GYRO_HWBP_MAX; ++i) {
        struct gyro_hwbp_entry *e = &gyro_hwbp_tbl[i];
        if (!e->used || e->pid != pid)
            continue;
        if (addr != 0 && e->addr != addr)
            continue;
        evts[nevts++] = e->evt;
        e->used = false;
        e->evt  = NULL;
        freed++;
    }
    spin_unlock_irqrestore(&gyro_hwbp_lock, flags);
    for (i = 0; i < nevts; ++i)
        gyro_unreg_hwbp(evts[i]);
    return freed > 0 ? 0 : -ENOENT;
}

static void gyro_hwbp_clear_all(void)
{
    int i;
    unsigned long flags;
    struct perf_event *evts[GYRO_HWBP_MAX];
    int nevts = 0;

    if (!gyro_unreg_hwbp)
        return;
    spin_lock_irqsave(&gyro_hwbp_lock, flags);
    for (i = 0; i < GYRO_HWBP_MAX; ++i) {
        if (gyro_hwbp_tbl[i].used) {
            evts[nevts++] = gyro_hwbp_tbl[i].evt;
            gyro_hwbp_tbl[i].used = false;
            gyro_hwbp_tbl[i].evt  = NULL;
        }
    }
    spin_unlock_irqrestore(&gyro_hwbp_lock, flags);
    for (i = 0; i < nevts; ++i)
        gyro_unreg_hwbp(evts[i]);
}

#endif // __GYRO_HWBP_H__
