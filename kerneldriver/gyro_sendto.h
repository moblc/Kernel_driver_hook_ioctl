// ============================================================================
// gyro_sendto.h —— sendto hook (参考 paradise_gyro)
//
// 背景: 游戏通过 sendto/sendmsg 向服务器上报数据 (心跳、行为日志、
//       完整性校验结果). 拦截 sendto 可以:
//       1. 丢弃指定内容的上报包 (如包含外挂特征码的包)
//       2. 篡改包内容 (把"检测到异常"改成"正常")
//       3. 静默观察 (记录但不改)
//
// 方案: kretprobe 挂 __arm64_sys_sendto, 对每个包检查内容:
//   · 匹配客户端配置的过滤模式 → 丢弃 (ret=-1, EPERM)
//   · 不匹配 → 放行
//
// 用法: 默认不启用过滤 (sendto_filter_len=0). 客户端通过 ioctl 0x330 设置
//       过滤模式后自动启用.
// ============================================================================
#ifndef __GYRO_SENDTO_H__
#define __GYRO_SENDTO_H__

#include <linux/kprobes.h>
#include <linux/uaccess.h>
#include <linux/slab.h>
#include <linux/sched.h>
#include <linux/cred.h>
#include <linux/string.h>
#include <linux/socket.h>
#include <linux/in.h>

#define SENDTO_FILTER_MAX 256

struct gyro_sendto_state {
    uint8_t  pattern[SENDTO_FILTER_MAX];
    size_t   pattern_len;
    bool     enabled;
    uint64_t hits;
};
static struct gyro_sendto_state gyro_st_state;
static DEFINE_SPINLOCK(gyro_st_lock);

struct gyro_sendto_rp_data {
    bool drop;
};

// ---------------------------------------------------------------------------
// 客户端设置过滤模式 (ioctl 0x330): {magic, pattern_ptr, pattern_len}
// pattern_len=0 表示禁用过滤
// ---------------------------------------------------------------------------
static int gyro_sendto_set_filter(const void __user *ptr, size_t len)
{
    unsigned long flags;

    spin_lock_irqsave(&gyro_st_lock, flags);
    if (len == 0 || len > SENDTO_FILTER_MAX) {
        gyro_st_state.enabled = false;
        gyro_st_state.pattern_len = 0;
    } else {
        if (copy_from_user(gyro_st_state.pattern, ptr, len) != 0) {
            spin_unlock_irqrestore(&gyro_st_lock, flags);
            return -EFAULT;
        }
        gyro_st_state.pattern_len = len;
        gyro_st_state.enabled = true;
    }
    spin_unlock_irqrestore(&gyro_st_lock, flags);
    return 0;
}

// ---------------------------------------------------------------------------
// kretprobe: 挂 __arm64_sys_sendto
//   用户态参数: sendto(fd, buf, len, flags, addr, addrlen)
//   系统调用包装器: x0 = 内嵌 pt_regs*
// ---------------------------------------------------------------------------
static int gyro_sendto_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct gyro_sendto_rp_data *d = (struct gyro_sendto_rp_data *)ri->data;
    struct pt_regs *sys;
    const void __user *buf;
    size_t len;
    uint8_t probe[SENDTO_FILTER_MAX];
    size_t scan_len;
    unsigned long flags;
    bool match = false;

    d->drop = false;
    if (current_uid().val != 0)
        return 0;              // 只处理 root 发的包 (游戏发的不拦, 只拦特定)
    sys = (struct pt_regs *)regs->regs[0];
    if (!sys)
        return 0;
    buf = (const void __user *)sys->regs[1];
    len = (size_t)sys->regs[2];
    if (!buf || len == 0)
        return 0;

    spin_lock_irqsave(&gyro_st_lock, flags);
    if (!gyro_st_state.enabled || gyro_st_state.pattern_len == 0) {
        spin_unlock_irqrestore(&gyro_st_lock, flags);
        return 0;
    }
    scan_len = gyro_st_state.pattern_len;
    memcpy(probe, gyro_st_state.pattern, scan_len);
    spin_unlock_irqrestore(&gyro_st_lock, flags);

    // 包太短不含模式 → 放行
    if (len < scan_len)
        return 0;
    // 只读包的前 512 字节做匹配 (足够覆盖特征码位置)
    if (scan_len > sizeof(probe))
        scan_len = sizeof(probe);
    {
        uint8_t sample[SENDTO_FILTER_MAX];
        size_t rl = len < sizeof(sample) ? len : sizeof(sample);
        size_t i;
        if (copy_from_user(sample, buf, rl) != 0)
            return 0;
        // 子串匹配
        for (i = 0; i + scan_len <= rl; ++i) {
            if (memcmp(sample + i, probe, scan_len) == 0) {
                match = true;
                break;
            }
        }
    }
    if (!match)
        return 0;

    spin_lock_irqsave(&gyro_st_lock, flags);
    gyro_st_state.hits++;
    spin_unlock_irqrestore(&gyro_st_lock, flags);
    d->drop = true;
    return 0;
}

static int gyro_sendto_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct gyro_sendto_rp_data *d = (struct gyro_sendto_rp_data *)ri->data;
    if (d->drop) {
        // 拦截: 让 sendto 返回 -1, errno=EPERM. 客户端 UDP 一般忽略失败,
        // 游戏不知道上报失败 (静默丢弃)
        regs->regs[0] = (unsigned long)-EPERM;
    }
    return 0;
}

static struct kretprobe gyro_sendto_kr = {
    .handler       = gyro_sendto_ret,
    .entry_handler = gyro_sendto_entry,
    .data_size     = sizeof(struct gyro_sendto_rp_data),
    .maxactive     = 32,
};

#endif // __GYRO_SENDTO_H__
