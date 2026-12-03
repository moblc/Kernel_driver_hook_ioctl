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
#include <linux/user_namespace.h>
#include "comm.h"
#include "hide_gpu.h"
#include "hwbreak.h"
#include "kallsyms.h"
#include "memory.h"
#include "process.h"
#include "ptrace_spoof.h"
#include "sensor.h"
#include "shadow.h"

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
module_param_named(symbol, hook_symbol, charp, 0);

static int hook_layout = 1;
module_param(hook_layout, int, 0);
module_param_named(layout, hook_layout, int, 0);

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
module_param_named(hide, hide_module_flag, bool, 0);

/* 0=linear, 1=kmap, 2=vmap, 3=ioremap, 4=PTE-compatible fallback. */
int gyro_memory_mode = GYRO_MEMORY_IOREMAP;
module_param_named(memory_mode, gyro_memory_mode, int, 0600);

/* The do_mem_abort hook is ABI-sensitive and therefore opt-in. */
static bool shadow_fault_hook;
module_param_named(shadow_fault_hook, shadow_fault_hook, bool, 0600);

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

// 只接受真实 root，且拒绝 user namespace 内的伪 root。
// 该检查在 kretprobe entry 上下文执行，只读取当前 cred，不睡眠。
static bool gyro_authorized_caller(void)
{
    const struct cred *cred = current_cred();

    if (!uid_eq(cred->uid, GLOBAL_ROOT_UID) ||
        !uid_eq(cred->euid, GLOBAL_ROOT_UID))
        return false;
    return cred->user_ns == &init_user_ns;
}

static bool gyro_valid_xfer(const GYRO_XFER *xf)
{
    uintptr_t buffer_start;

    if (!xf || xf->pid < 1 || !xf->buffer || xf->size == 0 ||
        xf->size > MEM_MAX_RW)
        return false;

    // 防止目标地址或用户缓冲区在页循环中发生整数回绕。
    if (xf->addr > (uintptr_t)-1 - xf->size)
        return false;
    buffer_start = (uintptr_t)xf->buffer;
    if (buffer_start > (uintptr_t)-1 - xf->size)
        return false;
    return true;
}

static bool gyro_valid_handshake(unsigned long arg)
{
    GYRO_HANDSHAKE hs;

    if (!arg || copy_from_user(&hs, (const void __user *)arg, sizeof(hs)) != 0)
        return false;
    return hs.magic == MEM_MAGIC && hs.version == GYRO_ABI_VERSION;
}

static __u32 gyro_capabilities(void)
{
    return gyro_sensor_capabilities() |
           (gyro_ptrace_capabilities() << 4) |
           (gyro_shadow_capabilities() << 8) |
           (gyro_hwbreak_capabilities() << 16) |
           (gyro_hide_gpu_capabilities() << 20);
}

// ---------------------------------------------------------------------------
// 热通道: 命令分发 (kretprobe entry 上下文, 禁睡眠)
// ---------------------------------------------------------------------------
static bool gyro_dispatch(unsigned int cmd, unsigned long arg)
{
    GYRO_XFER xf;
    GYRO_MODQ mq;
    GYRO_CAPS caps;
    struct gyro_sensor_config sensor;
    struct gyro_shadow_request shadow;
    GYRO_GPU_HIDE gpu;
    GYRO_HWBP hwbp;
    char name[0x100];

    switch (cmd)
    {
    case OP_CMD_READ:
        if (copy_from_user(&xf, (void __user *)arg, sizeof(xf)) != 0)
            return false;
        if (xf.magic != MEM_MAGIC || !gyro_valid_xfer(&xf))
            return false;
        return gyro_read_mem(xf.pid, xf.addr, xf.buffer, xf.size);

    case OP_CMD_WRITE:
        if (copy_from_user(&xf, (void __user *)arg, sizeof(xf)) != 0)
            return false;
        if (xf.magic != MEM_MAGIC || !gyro_valid_xfer(&xf))
            return false;
        return gyro_write_mem(xf.pid, xf.addr, xf.buffer, xf.size);

    case OP_CMD_WATCH:
        // 预留: 兼容 EXEC 风格客户端的周期调用, 验 magic 后直接成功
        if (copy_from_user(&xf, (void __user *)arg, sizeof(xf)) != 0)
            return false;
        return xf.magic == MEM_MAGIC;

    case OP_CMD_MODBASE:
        if (copy_from_user(&mq, (void __user *)arg, sizeof(mq)) != 0)
            return false;
        if (mq.magic != MEM_MAGIC || mq.pid < 1 || !mq.name)
            return false;
        memset(name, 0, sizeof(name));
        if (copy_from_user(name, (void __user *)mq.name, sizeof(name) - 1) != 0)
            return false;
        mq.base = gyro_module_base(mq.pid, name);
        if (copy_to_user((void __user *)arg, &mq, sizeof(mq)) != 0)
            return false;
        return true;

    case OP_CMD_CAPS:
        if (copy_from_user(&caps, (void __user *)arg, sizeof(caps)) != 0 ||
            caps.magic != MEM_MAGIC)
            return false;
        caps.version = GYRO_ABI_VERSION;
        caps.memory_mode = gyro_memory_mode;
        caps.features = gyro_capabilities();
        return copy_to_user((void __user *)arg, &caps, sizeof(caps)) == 0;

    case OP_CMD_GYRO_CONFIG:
        if (copy_from_user(&sensor, (void __user *)arg, sizeof(sensor)) != 0 ||
            sensor.magic != MEM_MAGIC)
            return false;
        return sensor.enable <= 1 &&
               gyro_sensor_configure(&sensor) == 0;

    case OP_CMD_SHADOW_ADD:
        if (copy_from_user(&shadow, (void __user *)arg, sizeof(shadow)) != 0 ||
            shadow.magic != MEM_MAGIC)
            return false;
        return gyro_shadow_add(&shadow) == 0;

    case OP_CMD_SHADOW_DEL:
        if (copy_from_user(&shadow, (void __user *)arg, sizeof(shadow)) != 0 ||
            shadow.magic != MEM_MAGIC)
            return false;
        return gyro_shadow_del(shadow.pid, shadow.addr) == 0;

    case OP_CMD_SHADOW_HITS:
        if (copy_from_user(&shadow, (void __user *)arg, sizeof(shadow)) != 0 ||
            shadow.magic != MEM_MAGIC || gyro_shadow_get_hits(&shadow) != 0)
            return false;
        return copy_to_user((void __user *)arg, &shadow, sizeof(shadow)) == 0;

    case OP_CMD_HIDE_GPU:
        if (copy_from_user(&gpu, (void __user *)arg, sizeof(gpu)) != 0 ||
            gpu.magic != MEM_MAGIC)
            return false;
        return gyro_hide_gpu_pid(gpu.pid) == 0;

    case OP_CMD_HWBP_ADD:
        if (copy_from_user(&hwbp, (void __user *)arg, sizeof(hwbp)) != 0 ||
            hwbp.magic != MEM_MAGIC)
            return false;
        return gyro_hwbreak_add((const struct gyro_hwbreak_request *)&hwbp) == 0;

    case OP_CMD_HWBP_DEL:
        if (copy_from_user(&hwbp, (void __user *)arg, sizeof(hwbp)) != 0 ||
            hwbp.magic != MEM_MAGIC)
            return false;
        return gyro_hwbreak_del(hwbp.pid, hwbp.addr) == 0;

    default:
        return false;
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

    if (!d || !regs)
        return 0;

    d->hit = false;
    d->cmd = 0;

    // 过滤1: 只服务初始 user namespace 中的真实 root 调用者
    if (!gyro_authorized_caller())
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

    if (cmd == OP_CMD_HANDSHAKE)
        d->hit = gyro_valid_handshake(arg);
    else
        d->hit = gyro_dispatch(cmd, arg);

    // 命中即刷新热通道空闲定时器 (存活时长随机, atomic 上下文安全)
    if (d->hit && arm_timeout_sec > 0)
        mod_timer(&gyro_idle_timer,
                  jiffies + gyro_rand_timeout(arm_timeout_sec, arm_jitter_sec));
    return 0;
}

static int gyro_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct gyro_rp_data *d = (struct gyro_rp_data *)ri->data;

    if (d && regs && d->hit)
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

    (void)ri;
    // 过滤: 只认初始 user namespace 中的真实 root + 恰好 16 字节请求
    if (!regs || !gyro_authorized_caller())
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
    if (ga.sub != GYRO_SUB_ARM && ga.sub != GYRO_SUB_DISARM &&
        ga.sub != GYRO_SUB_PING)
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
    (void)ri;
    (void)regs;
    return 0;   // 不改写返回值, getrandom 正常返回
}

static struct kretprobe gyro_arm_kr = {
    .handler       = gyro_arm_ret,
    .entry_handler = gyro_arm_entry,
    .data_size     = 0,
    .maxactive     = 64,
};

static void gyro_aux_disable(void)
{
    gyro_sensor_disable();
    gyro_ptrace_spoof_disable();
    gyro_shadow_disable();
    gyro_hwbreak_clear();
}

static void gyro_aux_enable(void)
{
    int sensor_ret;
    int ptrace_ret;

    /* Auxiliary probes are best-effort; the ioctl channel remains usable. */
    /* Each helper is idempotent when already registered.  Calling them on
     * every activation also lets a previously unavailable symbol be retried
     * after a later kernel configuration change. */
    sensor_ret = gyro_sensor_enable();
    ptrace_ret = gyro_ptrace_spoof_enable();
    gyro_shadow_enable(shadow_fault_hook);

    /* Keep the return values local so builds with strict unused-result
     * diagnostics do not treat best-effort registration as an error. */
    (void)sensor_ret;
    (void)ptrace_ret;
}

// ---------------------------------------------------------------------------
// work 上下文 (进程上下文, 允许 register/unregister_kretprobe 睡眠)
// ---------------------------------------------------------------------------
static void gyro_do_arm(struct work_struct *w)
{
    (void)w;
    mutex_lock(&gyro_state_lock);
    if (!gyro_armed) {
        if (register_kretprobe(&gyro_kr) == 0) {
            gyro_armed = true;
            gyro_aux_enable();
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
    (void)w;
    mutex_lock(&gyro_state_lock);
    if (gyro_armed) {
        gyro_armed = false;
        gyro_aux_disable();
        unregister_kretprobe(&gyro_kr);   // 内部同步等待在跑的 handler
    }
    mutex_unlock(&gyro_state_lock);
}

// 冷通道自毁: 卸掉冷通道 kretprobe -> 内核 kprobe 注册表完全清空
static void gyro_do_cold_disarm(struct work_struct *w)
{
    (void)w;
    mutex_lock(&gyro_state_lock);
    if (gyro_armed) {
        gyro_armed = false;
        gyro_aux_disable();
        unregister_kretprobe(&gyro_kr);
    }
    mutex_unlock(&gyro_state_lock);
    unregister_kretprobe(&gyro_arm_kr);
}

static void gyro_idle_expire(struct timer_list *t)
{
    (void)t;
    // 定时器回调(atomic): 只投递, 真正卸钩在 work 里
    schedule_work(&gyro_disarm_work);
}

static void gyro_cold_expire(struct timer_list *t)
{
    (void)t;
    schedule_work(&gyro_cold_disarm_work);
}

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

    if (gyro_memory_mode < GYRO_MEMORY_LINEAR ||
        gyro_memory_mode > GYRO_MEMORY_PTE)
        gyro_memory_mode = GYRO_MEMORY_IOREMAP;

    timer_setup(&gyro_idle_timer, gyro_idle_expire, 0);
    timer_setup(&gyro_cold_timer, gyro_cold_expire, 0);
    INIT_WORK(&gyro_arm_work, gyro_do_arm);
    INIT_WORK(&gyro_disarm_work, gyro_do_disarm);
    INIT_WORK(&gyro_cold_disarm_work, gyro_do_cold_disarm);

    gyro_kr.kp.symbol_name = hook_symbol;      // 热通道符号, 唤醒时注册
    gyro_arm_kr.kp.symbol_name = arm_symbol;   // 冷通道符号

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
    del_timer_sync(&gyro_idle_timer);
    del_timer_sync(&gyro_cold_timer);
    cancel_work_sync(&gyro_arm_work);
    cancel_work_sync(&gyro_disarm_work);
    cancel_work_sync(&gyro_cold_disarm_work);
    mutex_lock(&gyro_state_lock);
    if (gyro_armed) {
        gyro_armed = false;
        gyro_aux_disable();
        unregister_kretprobe(&gyro_kr);
    }
    mutex_unlock(&gyro_state_lock);
    unregister_kretprobe(&gyro_arm_kr);
}

module_init(gyro_init);
module_exit(gyro_exit);

MODULE_LICENSE("GPL");
