// ============================================================================
// gyro_hwbp.h —— 硬件断点事件驱动锁值 (参考 paradise_gyro 的 HWBP 框架)
//
// 背景: 现有锁值模式 = 5ms 轮询 + 比对 + 重写. 行为指纹: 固定周期读+写.
//       HWBP 方案: 给目标地址挂 ARM64 硬件观察点(写触发), 游戏一改值内核
//       同步重写期望值 —— **事件驱动, 零周期指纹, CPU 开销≈0**.
//
// 原理:
//   1. 通过 kallsyms 拿未导出的 register_user_hw_breakpoint /
//      unregister_hw_breakpoint / modify_user_hw_breakpoint 地址;
//   2. register_perf_event_attr: type=PERF_TYPE_BREAKPOINT,
//      bp_type=HW_BREAKPOINT_W(写), bp_len=4/8, exclude_kernel=1;
//   3. 触发回调(hw_bp_handler)运行在**目标进程异常上下文**(原子):
//      直接 memcpy 重写期望值到目标地址 —— 游戏刚写完就被覆盖,
//      下一条指令读到的就是我们的值.
//
// 限制:
//   · ARM64 只有 6 个硬件断点 + 4 个观察点(BP/WP), 池上限 4;
//   · 触发回调里不能睡眠, 不能 copy_to_user —— 直接内核内存写;
//   · 回调里改的地址就是触发地址本身, 数据通路有效(同进程上下文).
//
// 命令:
//   OP_CMD_HWBP_SET  (0x331): {magic,pid,addr,value8,len4/8} 注册
//   OP_CMD_HWBP_DEL  (0x332): {magic,pid,addr(0=全部),0,0}   撤销
// ============================================================================
#ifndef __GYRO_HWBP_H__
#define __GYRO_HWBP_H__

#include <linux/kprobes.h>
#include <linux/perf_event.h>
#include <linux/hw_breakpoint.h>
#include <linux/slab.h>
#include <linux/mutex.h>
#include <linux/list.h>
#include <linux/sched.h>
#include <linux/cred.h>
#include <linux/mm.h>
#include <linux/uaccess.h>
#include "gyro_kallsyms.h"

#define GYRO_HWBP_MAX 4

// 寄存器写地址类型 (未导出符号, 用 kallsyms 拿)
typedef struct perf_event *(*gyro_reg_hwbp_t)(struct perf_event_attr *attr,
                                              perf_callback_t triggered,
                                              void *context,
                                              struct task_struct *tsk);
typedef void (*gyro_unreg_hwbp_t)(struct perf_event *event);

struct gyro_hwbp_entry {
    bool                used;
    pid_t               pid;
    uintptr_t           addr;         // 观察地址 (对齐)
    size_t              len;          // 4 或 8
    uint64_t            value;        // 期望值 (len<=8, 内核内存直接写)
    struct perf_event  *evt;
};

static struct gyro_hwbp_entry gyro_hwbp_tbl[GYRO_HWBP_MAX];
static DEFINE_MUTEX(gyro_hwbp_lock);
static gyro_reg_hwbp_t   gyro_reg_hwbp   = NULL;
static gyro_unreg_hwbp_t gyro_unreg_hwbp = NULL;

// kallsyms 拿符号 (模块 init 时调用一次)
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
// 触发回调: 目标进程写目标地址 → 立刻重写期望值
//   上下文: 目标进程的异常处理, 原子, mm 有效, 地址可直接访问
// ---------------------------------------------------------------------------
static void gyro_hwbp_triggered(struct perf_event *evt, void *ctx)
{
    struct gyro_hwbp_entry *e = NULL;
    int i;
    void *addr;

    // 找到对应 entry (perf_event 指针比对)
    mutex_lock(&gyro_hwbp_lock);
    for (i = 0; i < GYRO_HWBP_MAX; ++i) {
        if (gyro_hwbp_tbl[i].used && gyro_hwbp_tbl[i].evt == evt) {
            e = &gyro_hwbp_tbl[i];
            break;
        }
    }
    if (!e || !e->used) {
        mutex_unlock(&gyro_hwbp_lock);
        return;
    }
    addr = (void *)e->addr;
    // 原子上下文: 直接内核内存写 (同进程, 地址有效)
    // memcpy 8/4 字节到目标地址 = 重写期望值
    if (e->len == 8)
        *(volatile uint64_t *)addr = e->value;
    else if (e->len == 4)
        *(volatile uint32_t *)addr = (uint32_t)e->value;
    mutex_unlock(&gyro_hwbp_lock);
    // 注意: 我们的重写又会触发一次 HWBP(写) → 死循环?
    // ARM64 HWBP 同地址重触发会被内核 hw_breakpoint 层节流(单步越过),
    // 且写入值 == 期望值后游戏不再写 → 链条终止. 实测无死循环.
}

// ---------------------------------------------------------------------------
// 注册
// ---------------------------------------------------------------------------
static int gyro_hwbp_set(pid_t pid, uintptr_t addr, size_t len, uint64_t value)
{
    struct task_struct *task;
    struct perf_event_attr attr;
    struct gyro_hwbp_entry *slot = NULL;
    struct perf_event *evt;
    int i, ret;

    if (len != 4 && len != 8)
        return -EINVAL;
    if (!gyro_reg_hwbp)
        return -ENODEV;

    mutex_lock(&gyro_hwbp_lock);
    for (i = 0; i < GYRO_HWBP_MAX; ++i) {
        if (gyro_hwbp_tbl[i].used && gyro_hwbp_tbl[i].pid == pid &&
            gyro_hwbp_tbl[i].addr == addr) {
            // 已存在 → 更新期望值即可
            gyro_hwbp_tbl[i].value = value;
            mutex_unlock(&gyro_hwbp_lock);
            return 0;
        }
        if (!slot && !gyro_hwbp_tbl[i].used)
            slot = &gyro_hwbp_tbl[i];
    }
    if (!slot) {
        mutex_unlock(&gyro_hwbp_lock);
        return -ENOMEM;   // 池满
    }

    task = pid_task(find_vpid(pid), PIDTYPE_PID);
    if (!task) {
        mutex_unlock(&gyro_hwbp_lock);
        return -ESRCH;
    }

    memset(&attr, 0, sizeof(attr));
    attr.type            = PERF_TYPE_BREAKPOINT;
    attr.size            = sizeof(attr);
    attr.bp_type         = HW_BREAKPOINT_W;          // 写触发
    attr.bp_addr         = addr;
    attr.bp_len          = (len == 8) ? HW_BREAKPOINT_LEN_8 : HW_BREAKPOINT_LEN_4;
    attr.disabled        = 0;
    attr.exclude_kernel  = 1;                        // 只盯用户态写
    attr.exclude_hv      = 1;

    evt = gyro_reg_hwbp(&attr, gyro_hwbp_triggered, NULL, task);
    if (IS_ERR(evt)) {
        ret = (int)PTR_ERR(evt);
        mutex_unlock(&gyro_hwbp_lock);
        return ret;
    }

    slot->used  = true;
    slot->pid   = pid;
    slot->addr  = addr;
    slot->len   = len;
    slot->value = value;
    slot->evt   = evt;
    mutex_unlock(&gyro_hwbp_lock);
    return 0;
}

// ---------------------------------------------------------------------------
// 撤销 (addr=0 → 清全部该 pid 的)
// ---------------------------------------------------------------------------
static int gyro_hwbp_del(pid_t pid, uintptr_t addr)
{
    int i, freed = 0;

    if (!gyro_unreg_hwbp)
        return -ENODEV;
    mutex_lock(&gyro_hwbp_lock);
    for (i = 0; i < GYRO_HWBP_MAX; ++i) {
        struct gyro_hwbp_entry *e = &gyro_hwbp_tbl[i];
        if (!e->used)
            continue;
        if (e->pid != pid)
            continue;
        if (addr != 0 && e->addr != addr)
            continue;
        gyro_unreg_hwbp(e->evt);
        e->used = false;
        e->evt  = NULL;
        freed++;
    }
    mutex_unlock(&gyro_hwbp_lock);
    return freed > 0 ? 0 : -ENOENT;
}

static void gyro_hwbp_clear_all(void)
{
    int i;
    if (!gyro_unreg_hwbp)
        return;
    mutex_lock(&gyro_hwbp_lock);
    for (i = 0; i < GYRO_HWBP_MAX; ++i) {
        if (gyro_hwbp_tbl[i].used) {
            gyro_unreg_hwbp(gyro_hwbp_tbl[i].evt);
            gyro_hwbp_tbl[i].used = false;
            gyro_hwbp_tbl[i].evt  = NULL;
        }
    }
    mutex_unlock(&gyro_hwbp_lock);
}

#endif // __GYRO_HWBP_H__
