#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/uaccess.h>
#include <linux/slab.h>
#include <linux/sched.h>
#include <linux/cred.h>
#include <linux/mm.h>
#include <linux/list.h>
#include <linux/kobject.h>
#include <linux/timer.h>
#include <linux/workqueue.h>
#include <linux/mutex.h>
#include <linux/random.h>
#include "comm.h"
#include "memory.h"
#include "process.h"
#include "gyro_shadow.h"
#include "gyro_kallsyms.h"
#include "gyro_physmem.h"
#include "gyro_ptrace.h"
#include "gyro_sendto.h"
#include "gyro_hwbp.h"
#include "gyro_textpatch.h"

// ============================================================================
// gyro 风格驱动 v4 —— 全通道空闲自毁 + 时序随机化:
//
//   冷通道 (非永久): kretprobe 挂 arm_symbol (默认 __arm64_sys_getrandom).
//     只处理 16 字节 {MEM_MAGIC, sub} 包:
//       sub=1 唤醒热通道 / sub=2 休眠热通道 / sub=3 心跳续期.
//     空闲 cold_timeout_sec 秒(默认300)无任何合法命令 -> 自动卸钩.
//     客户端使用期间每 <300s 发一次心跳; 工具退出/崩溃后,
//     内核在超时后完全恢复原状 -> 长期挂机时 kprobe 注册表里空无一物.
//
//   热通道 (按需): kretprobe 挂 hook_symbol (默认 __arm64_sys_ioctl).
//     空闲存活时长随机化: arm_timeout_sec + get_random_int()%jitter_ms,
//     消除固定周期模式; 同样空闲自动卸钩.
//
//   1. magic + uid==0 双重过滤: 非 root 进程(游戏)探测与未装驱动一致
//   2. kretprobe 回写返回值: 命中的命令一律返回 0
//   3. 全部符号 gyro_* 传感器伪装命名; 零 printk; 无设备节点/proc/sysfs
//   4. 默认即隐藏模块; llvm-strip --strip-all 后 .ko 无符号表
//
// 参数:
//   insmod qpnp_lcdb_dbg.ko                  # 默认即隐藏+全默认参数
//   insmod qpnp_lcdb_dbg.ko hide=0           # 调试: 不隐藏, 可 rmmod
//   insmod qpnp_lcdb_dbg.ko symbol="sock_ioctl" layout=0   # 符号缺失时备用
//
//   layout=1: 被挂函数是系统调用包装器, x0 指向用户态 pt_regs 副本
//   layout=0: 被挂函数直接收 (fd/sock, cmd, arg) 于 x0/x1/x2
//   arm_timeout_sec<=0: 禁用热通道空闲自毁
//   cold_timeout_sec<=0: 禁用冷通道空闲自毁 (常驻, 旧行为)
// ============================================================================

static char *hook_symbol = "__arm64_sys_ioctl";
module_param(hook_symbol, charp, 0);

static int hook_layout = 1;
module_param(hook_layout, int, 0);

static char *arm_symbol = "__arm64_sys_getrandom";
module_param(arm_symbol, charp, 0);

static int arm_timeout_sec = 10;
module_param(arm_timeout_sec, int, 0);

// 热通道存活抖动上限(秒): 实际存活 = arm_timeout_sec + rand()%arm_jitter_sec
static int arm_jitter_sec = 7;
module_param(arm_jitter_sec, int, 0);

// 冷通道空闲自毁(秒): 无任何合法命令(含心跳)后自动卸钩, 内核完全恢复原状
static int cold_timeout_sec = 300;
module_param(cold_timeout_sec, int, 0);

// 默认隐藏模块 (加载即摘除 lsmod//proc/modules//sysmodule);
// 仅当显式传 hide=0 时才保留可见 (用于临时调试需要 rmmod 的场景)
static bool hide_module_flag = true;
module_param(hide_module_flag, bool, 0);

// 加载时隐藏 debugfs 下的 kgsl/cts 目录 (高通平台专项, 默认开)
static bool hide_vendor_dirs_flag = true;
module_param(hide_vendor_dirs_flag, bool, 0);

struct gyro_rp_data {
    unsigned int cmd;
    bool         hit;
};

// ---------------------------------------------------------------------------
// 随机超时计算 (秒级, 消除固定周期模式)
// ---------------------------------------------------------------------------
static unsigned long gyro_rand_timeout(int base_sec, int jitter_sec)
{
    unsigned int r = 0;

    if (base_sec <= 0)
        return 0;
    if (jitter_sec <= 0)
        return (unsigned long)base_sec * HZ;
    get_random_bytes(&r, sizeof(r));
    return (unsigned long)(base_sec + (int)(r % (unsigned int)jitter_sec)) * HZ;
}

// ---------------------------------------------------------------------------
// 热通道: 命令分发 (kretprobe entry 上下文, 禁睡眠)
// ---------------------------------------------------------------------------
static void gyro_dispatch(unsigned int cmd, unsigned long arg, bool *hit)
{
    GYRO_XFER xf;
    GYRO_MODQ mq;
    char name[0x100];

    switch (cmd)
    {
    case OP_CMD_READ:
        if (copy_from_user(&xf, (void __user *)arg, sizeof(xf)) != 0)
            return;
        if (xf.magic != MEM_MAGIC)
            return;
        if (xf.pid < 1 || !xf.buffer || xf.size == 0 || xf.size > MEM_MAX_RW)
            return;
        gyro_read_mem(xf.pid, xf.addr, xf.buffer, xf.size);
        *hit = true;
        break;

    case OP_CMD_WRITE:
        if (copy_from_user(&xf, (void __user *)arg, sizeof(xf)) != 0)
            return;
        if (xf.magic != MEM_MAGIC)
            return;
        if (xf.pid < 1 || !xf.buffer || xf.size == 0 || xf.size > MEM_MAX_RW)
            return;
        gyro_write_mem(xf.pid, xf.addr, xf.buffer, xf.size);
        *hit = true;
        break;

    case OP_CMD_WATCH:
        // 预留: 兼容 EXEC 风格客户端的周期调用, 验 magic 后直接成功
        if (copy_from_user(&xf, (void __user *)arg, sizeof(xf)) != 0)
            return;
        if (xf.magic != MEM_MAGIC)
            return;
        *hit = true;
        break;

    case OP_CMD_MODBASE:
        if (copy_from_user(&mq, (void __user *)arg, sizeof(mq)) != 0)
            return;
        if (mq.magic != MEM_MAGIC)
            return;
        if (mq.pid < 1 || !mq.name)
            return;
        memset(name, 0, sizeof(name));
        if (copy_from_user(name, (void __user *)mq.name, sizeof(name) - 1) != 0)
            return;
        mq.base = gyro_module_base(mq.pid, name);
        if (copy_to_user((void __user *)arg, &mq, sizeof(mq)) != 0)
            return;
        *hit = true;
        break;

    case OP_CMD_SHADOW_SET: {
        // 影子页注册: 页对齐 va + fake 内容指针 (PAGE_SIZE)
        GYRO_SHADOW sh;
        if (copy_from_user(&sh, (void __user *)arg, sizeof(sh)) != 0)
            return;
        if (sh.magic != MEM_MAGIC)
            return;
        if (sh.pid < 1 || !sh.fake_ptr || sh.va == 0)
            return;
        if (gyro_shadow_set(sh.pid, sh.va, sh.fake_ptr) == 0)
            *hit = true;
        break;
    }

    case OP_CMD_SHADOW_DEL: {
        // 影子页撤销: va=0 清全部; 否则清指定页
        GYRO_SHADOW sh;
        if (copy_from_user(&sh, (void __user *)arg, sizeof(sh)) != 0)
            return;
        if (sh.magic != MEM_MAGIC)
            return;
        if (sh.pid < 1)
            return;
        if (gyro_shadow_clear(sh.pid, sh.va, sh.va == 0) == 0)
            *hit = true;
        break;
    }

    case OP_CMD_SENDTO_FILTER: {
        // sendto 过滤: {magic, pattern_ptr, pattern_len} len=0 禁用
        GYRO_XFER xf;
        if (copy_from_user(&xf, (void __user *)arg, sizeof(xf)) != 0)
            return;
        if (xf.magic != MEM_MAGIC)
            return;
        if (gyro_sendto_set_filter(xf.buffer, xf.size) == 0)
            *hit = true;
        break;
    }

    case OP_CMD_HWBP_SET: {
        // 硬件断点锁值: {magic,pid,addr,value,len(4/8)}
        GYRO_XFER xf;
        if (copy_from_user(&xf, (void __user *)arg, sizeof(xf)) != 0)
            return;
        if (xf.magic != MEM_MAGIC)
            return;
        if (xf.pid < 1 || xf.addr == 0 || (xf.size != 4 && xf.size != 8))
            return;
        // value 从 buffer 里拿 (8字节)
        {
            uint64_t v = 0;
            if (copy_from_user(&v, xf.buffer, xf.size) != 0)
                return;
            if (gyro_hwbp_set(xf.pid, xf.addr, xf.size, v) == 0)
                *hit = true;
        }
        break;
    }

    case OP_CMD_HWBP_DEL: {
        GYRO_XFER xf;
        if (copy_from_user(&xf, (void __user *)arg, sizeof(xf)) != 0)
            return;
        if (xf.magic != MEM_MAGIC)
            return;
        if (xf.pid < 1)
            return;
        if (gyro_hwbp_del(xf.pid, xf.addr) == 0)
            *hit = true;
        break;
    }

    case OP_CMD_TEXT_PATCH: {
        // 内核文本补丁: {magic,addr,insn_ptr(指向4字节),0} —— 高危, 调试用
        GYRO_XFER xf;
        uint32_t insn = 0;
        if (copy_from_user(&xf, (void __user *)arg, sizeof(xf)) != 0)
            return;
        if (xf.magic != MEM_MAGIC)
            return;
        if (xf.addr == 0 || !xf.buffer)
            return;
        if (copy_from_user(&insn, xf.buffer, 4) != 0)
            return;
        if (gyro_text_patch(xf.addr, insn) == 0)
            *hit = true;
        break;
    }

    case OP_CMD_TEXT_RESTORE: {
        GYRO_XFER xf;
        if (copy_from_user(&xf, (void __user *)arg, sizeof(xf)) != 0)
            return;
        if (xf.magic != MEM_MAGIC)
            return;
        if (xf.addr == 0)
            return;
        if (gyro_text_restore(xf.addr) == 0)
            *hit = true;
        break;
    }

    default:
        break;
    }
}

// 通道状态 (arm/disarm 只在 work 上下文改, 读在 handler 上下文)
static bool gyro_armed = false;
static DEFINE_MUTEX(gyro_state_lock);
static struct work_struct gyro_arm_work;
static struct work_struct gyro_disarm_work;
static struct work_struct gyro_cold_disarm_work;
static struct timer_list gyro_idle_timer;    // 热通道空闲
static struct timer_list gyro_cold_timer;    // 冷通道空闲

static int gyro_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct gyro_rp_data *d = (struct gyro_rp_data *)ri->data;
    unsigned int cmd;
    unsigned long arg;

    d->hit = false;
    d->cmd = 0;

    // 过滤1: 只服务 root 调用者, 游戏进程探测无效
    if (current_uid().val != 0)
        return 0;

    if (hook_layout == 1) {
        // __arm64_sys_ioctl(struct pt_regs *regs):
        // kprobe 的 regs->regs[0] 即该 pt_regs*, 里面是用户态参数
        struct pt_regs *sys = (struct pt_regs *)regs->regs[0];
        if (!sys)
            return 0;
        cmd = (unsigned int)sys->regs[1];   // ioctl 第2参 cmd
        arg = (unsigned long)sys->regs[2];  // ioctl 第3参 arg
    } else {
        // sock_ioctl / inet_ioctl: x1 = cmd, x2 = arg
        cmd = (unsigned int)regs->regs[1];
        arg = (unsigned long)regs->regs[2];
    }

    d->cmd = cmd;

    if (cmd == OP_CMD_HANDSHAKE) {
        d->hit = true;
    } else {
        gyro_dispatch(cmd, arg, &d->hit);
    }

    // 命中即刷新热通道空闲定时器 (存活时长随机, atomic 上下文安全)
    if (d->hit && arm_timeout_sec > 0)
        mod_timer(&gyro_idle_timer,
                  jiffies + gyro_rand_timeout(arm_timeout_sec, arm_jitter_sec));
    return 0;
}

static int gyro_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct gyro_rp_data *d = (struct gyro_rp_data *)ri->data;

    if (d->hit)
        regs->regs[0] = 0;
    return 0;
}

static struct kretprobe gyro_kr = {
    .handler       = gyro_ret,
    .entry_handler = gyro_entry,
    .data_size     = sizeof(struct gyro_rp_data),
    .maxactive     = 64,
};

// ---------------------------------------------------------------------------
// 冷通道: 唤醒/休眠/心跳 (kretprobe entry 上下文, 只投递 work, 不做重活)
// 任何合法命令(含心跳)都刷新冷通道空闲定时器
// ---------------------------------------------------------------------------
static int gyro_arm_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct pt_regs *sys;
    GYRO_ARM ga;

    // 过滤: 只认 root + 恰好 16 字节的 getrandom 调用, 普通调用零开销
    if (current_uid().val != 0)
        return 0;
    sys = (struct pt_regs *)regs->regs[0];
    if (!sys)
        return 0;
    if ((size_t)sys->regs[1] != sizeof(ga))
        return 0;
    if (copy_from_user(&ga, (const void __user *)sys->regs[0], sizeof(ga)) != 0)
        return 0;
    if (ga.magic != MEM_MAGIC)
        return 0;

    // 合法命令: 刷新冷通道存活窗口 (存活时长随机)
    if (cold_timeout_sec > 0)
        mod_timer(&gyro_cold_timer,
                  jiffies + gyro_rand_timeout(cold_timeout_sec,
                                              cold_timeout_sec / 2));

    if (ga.sub == GYRO_SUB_ARM)
        schedule_work(&gyro_arm_work);
    else if (ga.sub == GYRO_SUB_DISARM)
        schedule_work(&gyro_disarm_work);
    // sub=GYRO_SUB_PING: 仅续期, 不改热通道状态
    // getrandom 本身继续正常执行并回填随机数, 客户端不读输出, 无副作用
    return 0;
}

static int gyro_arm_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    return 0;   // 不改写返回值, getrandom 正常返回
}

static struct kretprobe gyro_arm_kr = {
    .handler       = gyro_arm_ret,
    .entry_handler = gyro_arm_entry,
    .data_size     = 0,
    .maxactive     = 64,
};

// ---------------------------------------------------------------------------
// work 上下文 (进程上下文, 允许 register/unregister_kretprobe 睡眠)
// ---------------------------------------------------------------------------
static void gyro_do_arm(struct work_struct *w)
{
    mutex_lock(&gyro_state_lock);
    if (!gyro_armed) {
        if (register_kretprobe(&gyro_kr) == 0) {
            gyro_armed = true;
            if (arm_timeout_sec > 0)
                mod_timer(&gyro_idle_timer,
                          jiffies + gyro_rand_timeout(arm_timeout_sec,
                                                      arm_jitter_sec));
        }
    }
    mutex_unlock(&gyro_state_lock);
}

static void gyro_do_disarm(struct work_struct *w)
{
    mutex_lock(&gyro_state_lock);
    if (gyro_armed) {
        gyro_armed = false;
        unregister_kretprobe(&gyro_kr);   // 内部同步等待在跑的 handler
    }
    mutex_unlock(&gyro_state_lock);
}

// 冷通道自毁: 卸掉冷通道 kretprobe -> 内核 kprobe 注册表完全清空
static void gyro_do_cold_disarm(struct work_struct *w)
{
    mutex_lock(&gyro_state_lock);
    if (gyro_armed) {
        gyro_armed = false;
        unregister_kretprobe(&gyro_kr);
    }
    mutex_unlock(&gyro_state_lock);
    unregister_kretprobe(&gyro_arm_kr);
}

static void gyro_idle_expire(struct timer_list *t)
{
    // 定时器回调(atomic): 只投递, 真正卸钩在 work 里
    schedule_work(&gyro_disarm_work);
}

static void gyro_cold_expire(struct timer_list *t)
{
    schedule_work(&gyro_cold_disarm_work);
}

// ---------------------------------------------------------------------------
// 影子页 fault hook: 挂 __do_page_fault (GKI 5.10 导出, 签名稳定)
//   int __do_page_fault(unsigned long far, unsigned int esr,
//                       unsigned long far_el2?...) —— 实际 5.10:
//   static int __kprobes do_page_fault(unsigned long far, unsigned int esr,
//                                      struct pt_regs *regs)
//   kretprobe 在 entry 拿: x0=far(故障虚地址), x1=esr(异常综合码)
//   取指异常 (EC=0x20/0x21) 且地址命中影子页 -> 切 P_fake+X 并退回其他页
//   注意: 这里只做查表和 pte 改写(不睡眠), 改不了也没关系 — 用户态会重试
// ---------------------------------------------------------------------------
static char *fault_symbol = "__do_page_fault";
module_param(fault_symbol, charp, 0);

static int gyro_fault_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    unsigned long far = regs->regs[0];
    unsigned int  esr = (unsigned int)regs->regs[1];
    unsigned int  ec  = (esr >> 26) & 0x3F;   // ESR_EL1.EC
    struct mm_struct *mm;

    // 只处理取指异常(游戏执行落到被保护的页)
    if (ec != ESR_EC_INSTR_ABORT_CUR && ec != ESR_EC_INSTR_ABORT_LEC)
        return 0;
    if (current_uid().val != 0 || gyro_shadow_count == 0)
        return 0;

    mm = current->mm;
    if (!mm)
        return 0;
    // 先退回所有处于"执行态"的页 -> 保证自查路径看到 P_real
    gyro_shadow_demote_others(mm, far);
    // 若 fault 地址在影子页里: 切到 P_fake + 加 X, 用户态重试后取到改后代码
    gyro_shadow_on_instr_fault(mm, far);
    // 不修改返回值 — 若没命中, 内核原本的处理照常进行
    return 0;
}

static int gyro_fault_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    return 0;
}

static struct kretprobe gyro_fault_kr = {
    .handler       = gyro_fault_ret,
    .entry_handler = gyro_fault_entry,
    .data_size     = 0,
    .maxactive     = 32,
};

// ---------------------------------------------------------------------------
// 隐藏层: 模块摘除 (lsmod / /proc/modules / /sys/module)
// 摘除后 rmmod 无法定位本模块 -> exit 永不执行, 卸载需重启
// ---------------------------------------------------------------------------
static bool gyro_hidden = false;

static void gyro_hide_module(void)
{
    list_del_init(&THIS_MODULE->list);
    kobject_del(&THIS_MODULE->mkobj.kobj);
    gyro_hidden = true;
}

static int __init gyro_init(void)
{
    int ret;

    // kallsyms 自查初始化 (ptrace/sendto/hwbp/textpatch 都依赖它拿未导出符号)
    gyro_kallsyms_init();
    // hwbp: register_user_hw_breakpoint 等未导出符号
    gyro_hwbp_init_syms();
    // textpatch: aarch64_insn_patch_text (5.10 GKI 导出, kallsyms 兜底)
    gyro_textpatch_init_syms();

    timer_setup(&gyro_idle_timer, gyro_idle_expire, 0);
    timer_setup(&gyro_cold_timer, gyro_cold_expire, 0);
    INIT_WORK(&gyro_arm_work, gyro_do_arm);
    INIT_WORK(&gyro_disarm_work, gyro_do_disarm);
    INIT_WORK(&gyro_cold_disarm_work, gyro_do_cold_disarm);

    gyro_kr.kp.symbol_name = hook_symbol;      // 热通道符号, 唤醒时注册
    gyro_arm_kr.kp.symbol_name = arm_symbol;   // 冷通道符号

    // ptrace hook (常驻): 隐藏硬件断点痕迹 (注册失败不影响其他功能)
    gyro_ptrace_kr.kp.symbol_name = "__arm64_sys_ptrace";
    if (register_kretprobe(&gyro_ptrace_kr) < 0) {
        // ptrace 符号缺失 → 功能降级, 不阻断
    }

    // sendto hook (常驻): 上报包过滤 (默认禁用, 客户端 0x330 设置后启用)
    gyro_sendto_kr.kp.symbol_name = "__arm64_sys_sendto";
    if (register_kretprobe(&gyro_sendto_kr) < 0) {
        // 同上, 降级
    }

    // 影子页 fault hook (常驻, 挂 do_page_fault; 符号缺失时跳过不致命)
    gyro_fault_kr.kp.symbol_name = fault_symbol;
    if (register_kretprobe(&gyro_fault_kr) < 0) {
        // 不阻断加载 — 影子页功能不可用但读写仍正常
    }

    // hide_kgsl / hide_cts: debugfs 目录摘除 (非致命, 目标目录不存在即跳过)
    if (hide_vendor_dirs_flag) {
        gyro_hide_kgsl();
        gyro_hide_cts();
    }

    ret = register_kretprobe(&gyro_arm_kr);
    if (ret < 0)
        return ret;

    // 冷通道首个存活窗口 (随机化; 超时无命令即完全卸钩)
    if (cold_timeout_sec > 0)
        mod_timer(&gyro_cold_timer,
                  jiffies + gyro_rand_timeout(cold_timeout_sec,
                                              cold_timeout_sec / 2));

    if (hide_module_flag)
        gyro_hide_module();
    return 0;
}

static void __exit gyro_exit(void)
{
    if (gyro_hidden)
        return;
    gyro_shadow_clear_all();            // 释放影子页
    gyro_hwbp_clear_all();              // 撤销全部硬件断点
    gyro_text_restore_all();            // 还原全部文本补丁
    unregister_kretprobe(&gyro_fault_kr);
    unregister_kretprobe(&gyro_ptrace_kr);
    unregister_kretprobe(&gyro_sendto_kr);
    gyro_kallsyms_exit();
    del_timer_sync(&gyro_idle_timer);
    del_timer_sync(&gyro_cold_timer);
    cancel_work_sync(&gyro_arm_work);
    cancel_work_sync(&gyro_disarm_work);
    cancel_work_sync(&gyro_cold_disarm_work);
    mutex_lock(&gyro_state_lock);
    if (gyro_armed) {
        gyro_armed = false;
        unregister_kretprobe(&gyro_kr);
    }
    mutex_unlock(&gyro_state_lock);
    unregister_kretprobe(&gyro_arm_kr);
}

module_init(gyro_init);
module_exit(gyro_exit);

MODULE_LICENSE("GPL");
