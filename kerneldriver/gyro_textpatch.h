// ============================================================================
// gyro_textpatch.h —— 内核文本补丁框架 + hide_kgsl/hide_cts
//                        (参考 paradise_gyro 的 kp_core_hook / hide_kgsl)
//
// ⚠️ 风险声明: 本文件改写内核只读代码段. Samsung Knox / 部分厂商内核会
//    校验 .text 完整性 → 触发即 brick 检测/重启. 生产环境务必先在测试机
//    验证, 且 patch 后立刻恢复(用完即还原, 不要长期挂).
//
// 功能 A: 内核文本补丁 (aarch64_insn_patch_text, 5.10 GKI 导出)
//   - patch:  备份原始指令 → 写入新指令 (单条 4 字节, ARM64)
//   - restore: 按备份恢复
//   - 用法: patch 内核函数入口一条 B/BL/NOP, 引流到我们的跳板, 用完还原.
//     本驱动自身不主动 patch 任何内核符号 —— 只提供能力给上层命令.
//
// 功能 B: hide_kgsl —— 高通 GPU 驱动目录隐藏
//   - debugfs_lookup("kgsl") 找 /sys/kernel/debug/kgsl 的 dentry;
//   - 从其父目录 d_subdirs 链表摘除 + d_drop → debugfs 里不可见;
//   - 模块加载时自动执行 (参数 hide_kgsl_flag=1 默认开);
//   - restore: 挂回链表 (重启即清, 无需恢复函数).
//
// 功能 C: hide_cts —— 兼容性测试状态隐藏 (简化实现)
//   - CTS 相关状态主要在 sysfs /sys/kernel/... 和 /vendor 与 ro. 属性里;
//   - 内核态可做的有限: 隐藏 debugfs 下的 cts 目录 (同 hide_kgsl 逻辑);
//   - 模块加载时自动执行.
// ============================================================================
#ifndef __GYRO_TEXTPATCH_H__
#define __GYRO_TEXTPATCH_H__

#include <linux/kprobes.h>
#include <linux/uaccess.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/version.h>
#include <linux/debugfs.h>
#include <linux/dcache.h>
#include "gyro_kallsyms.h"

// dentry 子链表字段: GKI 5.4/5.10/5.15 实测 d_child 均为直属成员
// (Al Viro dcache 重构在 GKI 全系内核回移/前置), <5.4 的老内核才在 union d_u 里
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 4, 0)
#define GYRO_D_CHILD(d) (&(d)->d_child)
#else
#define GYRO_D_CHILD(d) (&(d)->d_u.d_child)
#endif

// ---------------------------------------------------------------------------
// 功能 A: 文本补丁框架
// ---------------------------------------------------------------------------
typedef int (*aarch64_insn_patch_text_t)(void *dst, void *src, size_t len);
static aarch64_insn_patch_text_t gyro_patch_text_fn = NULL;

#define GYRO_PATCH_BACKUP_MAX 16
struct gyro_patch_backup {
    uintptr_t addr;
    uint32_t  orig_insn;
    bool      used;
};
static struct gyro_patch_backup gyro_patch_tbl[GYRO_PATCH_BACKUP_MAX];
static DEFINE_MUTEX(gyro_patch_lock);

static int gyro_textpatch_init_syms(void)
{
    if (!gyro_ks_lookup)
        return -ENODEV;
    gyro_patch_text_fn = (aarch64_insn_patch_text_t)
        gyro_kallsyms_lookup("aarch64_insn_patch_text");
    return gyro_patch_text_fn ? 0 : -ENOENT;
}

// 补丁: addr 写入一条 4 字节新指令, 原指令自动备份
//   new_insn 例子: ARM64 NOP = 0xD503201F
//                 跳转 = aarch64_insn_gen_branch_imm(...)
static int gyro_text_patch(uintptr_t addr, uint32_t new_insn)
{
    uint32_t insn_buf[1];
    uint32_t orig[1];
    int i, slot = -1, ret;

    if (!gyro_patch_text_fn)
        return -ENODEV;
    if (addr & 3)
        return -EINVAL;    // 4 字节对齐

    // 备份原指令 (内核内存直接读)
    memcpy(orig, (void *)addr, 4);

    mutex_lock(&gyro_patch_lock);
    for (i = 0; i < GYRO_PATCH_BACKUP_MAX; ++i) {
        if (gyro_patch_tbl[i].used && gyro_patch_tbl[i].addr == addr) {
            slot = i; break;
        }
        if (slot < 0 && !gyro_patch_tbl[i].used)
            slot = i;
    }
    if (slot < 0) {
        mutex_unlock(&gyro_patch_lock);
        return -ENOMEM;
    }

    insn_buf[0] = new_insn;
    // aarch64_insn_patch_text(dst, src, len_bytes): 内部处理 stop_machine
    ret = gyro_patch_text_fn((void *)addr, insn_buf, 4);
    if (ret != 0) {
        mutex_unlock(&gyro_patch_lock);
        return ret;
    }
    gyro_patch_tbl[slot].addr      = addr;
    gyro_patch_tbl[slot].orig_insn = orig[0];
    gyro_patch_tbl[slot].used      = true;
    mutex_unlock(&gyro_patch_lock);
    return 0;
}

// 恢复: addr 处写回备份的原指令
static int gyro_text_restore(uintptr_t addr)
{
    uint32_t insn_buf[1];
    int i, ret = -ENOENT;

    if (!gyro_patch_text_fn)
        return -ENODEV;
    mutex_lock(&gyro_patch_lock);
    for (i = 0; i < GYRO_PATCH_BACKUP_MAX; ++i) {
        if (!gyro_patch_tbl[i].used || gyro_patch_tbl[i].addr != addr)
            continue;
        insn_buf[0] = gyro_patch_tbl[i].orig_insn;
        ret = gyro_patch_text_fn((void *)addr, insn_buf, 4);
        if (ret == 0) {
            gyro_patch_tbl[i].used = false;
        }
        break;
    }
    mutex_unlock(&gyro_patch_lock);
    return ret;
}

// 全部还原 (模块卸载时)
static void gyro_text_restore_all(void)
{
    int i;
    uint32_t insn_buf[1];
    if (!gyro_patch_text_fn)
        return;
    mutex_lock(&gyro_patch_lock);
    for (i = 0; i < GYRO_PATCH_BACKUP_MAX; ++i) {
        if (!gyro_patch_tbl[i].used)
            continue;
        insn_buf[0] = gyro_patch_tbl[i].orig_insn;
        gyro_patch_text_fn((void *)gyro_patch_tbl[i].addr, insn_buf, 4);
        gyro_patch_tbl[i].used = false;
    }
    mutex_unlock(&gyro_patch_lock);
}

// ---------------------------------------------------------------------------
// 功能 B: hide_kgsl —— debugfs 下 kgsl 目录摘除
//   debugfs_lookup 在 5.10 存在但可能未导出 → kallsyms 拿.
// ---------------------------------------------------------------------------
typedef struct dentry *(*debugfs_lookup_t)(const char *name,
                                           struct dentry *parent);
static debugfs_lookup_t gyro_debugfs_lookup_fn = NULL;

static bool gyro_kgsl_hidden = false;

static int gyro_hide_kgsl(void)
{
    struct dentry *parent;

    if (gyro_kgsl_hidden)
        return 0;
    if (!gyro_ks_lookup)
        return -ENODEV;
    if (!gyro_debugfs_lookup_fn)
        gyro_debugfs_lookup_fn = (debugfs_lookup_t)
            gyro_kallsyms_lookup("debugfs_lookup");
    if (!gyro_debugfs_lookup_fn)
        return -ENOENT;

    parent = gyro_debugfs_lookup_fn("kgsl", NULL);
    if (!parent || IS_ERR(parent))
        return -ENOENT;

    // 从父目录的子链表摘除 + d_drop: debugfs 里立刻不可见
    spin_lock(&parent->d_lock);
    list_del_init(GYRO_D_CHILD(parent));
    spin_unlock(&parent->d_lock);
    d_drop(parent);

    gyro_kgsl_hidden = true;
    return 0;
}

// ---------------------------------------------------------------------------
// 功能 C: hide_cts —— debugfs 下 cts 目录摘除 (同 kgsl 逻辑)
// ---------------------------------------------------------------------------
static bool gyro_cts_hidden = false;

static int gyro_hide_cts(void)
{
    struct dentry *d;

    if (gyro_cts_hidden)
        return 0;
    if (!gyro_debugfs_lookup_fn) {
        if (!gyro_ks_lookup)
            return -ENODEV;
        gyro_debugfs_lookup_fn = (debugfs_lookup_t)
            gyro_kallsyms_lookup("debugfs_lookup");
        if (!gyro_debugfs_lookup_fn)
            return -ENOENT;
    }

    d = gyro_debugfs_lookup_fn("cts", NULL);
    if (!d || IS_ERR(d))
        return -ENOENT;   // 设备上可能没有 cts 目录, 非致命

    spin_lock(&d->d_lock);
    list_del_init(GYRO_D_CHILD(d));
    spin_unlock(&d->d_lock);
    d_drop(d);

    gyro_cts_hidden = true;
    return 0;
}

#endif // __GYRO_TEXTPATCH_H__
