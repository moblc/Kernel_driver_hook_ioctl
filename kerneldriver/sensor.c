#include <linux/atomic.h>
#include <linux/kprobes.h>
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/uaccess.h>

#include <asm/ptrace.h>

#include "sensor.h"

#define GYRO_SENSOR_EVENT_SIZE 104U
#define GYRO_SENSOR_MAX_BYTES (2U * 1024U * 1024U)
#define GYRO_SENSOR_TYPE_GYRO 4U
#define GYRO_SENSOR_TYPE_UNCALIBRATED 16U
#define GYRO_SENSOR_CAP_SENDTO (1U << 0)

struct gyro_sensor_state {
    bool enabled;
    __u32 type_mask;
    __u32 x_bits;
    __u32 y_bits;
};

static struct gyro_sensor_state gyro_sensor = {
    .type_mask = GYRO_SENSOR_TYPE_GYRO | GYRO_SENSOR_TYPE_UNCALIBRATED,
};
static DEFINE_SPINLOCK(gyro_sensor_lock);

static inline __u32 gyro_float_add_bits(__u32 lhs, __u32 rhs)
{
    int sign_lhs = lhs >> 31;
    int sign_rhs = rhs >> 31;
    int exp_lhs = (lhs >> 23) & 0xff;
    int exp_rhs = (rhs >> 23) & 0xff;
    __u32 mant_lhs = lhs & 0x7fffff;
    __u32 mant_rhs = rhs & 0x7fffff;
    __u32 mant;
    int sign;
    int exp;
    int shift;

    if (!((lhs | rhs) & 0x7fffffff))
        return 0;
    if (exp_lhs == 0xff)
        return lhs;
    if (exp_rhs == 0xff)
        return rhs;

    if (exp_lhs)
        mant_lhs |= 0x800000;
    else
        exp_lhs = 1;
    if (exp_rhs)
        mant_rhs |= 0x800000;
    else
        exp_rhs = 1;

    if (exp_lhs < exp_rhs) {
        __u32 tm = mant_lhs;
        int te = exp_lhs;
        int ts = sign_lhs;
        mant_lhs = mant_rhs;
        exp_lhs = exp_rhs;
        sign_lhs = sign_rhs;
        mant_rhs = tm;
        exp_rhs = te;
        sign_rhs = ts;
    }

    shift = exp_lhs - exp_rhs;
    if (shift > 24)
        mant_rhs = 0;
    else
        mant_rhs >>= shift;

    exp = exp_lhs;
    if (sign_lhs == sign_rhs) {
        mant = mant_lhs + mant_rhs;
        sign = sign_lhs;
        if (mant & 0x1000000) {
            mant >>= 1;
            exp++;
        }
    } else if (mant_lhs >= mant_rhs) {
        mant = mant_lhs - mant_rhs;
        sign = sign_lhs;
    } else {
        mant = mant_rhs - mant_lhs;
        sign = sign_rhs;
    }

    if (!mant)
        return 0;
    while ((mant & 0x800000) == 0 && exp > 1) {
        mant <<= 1;
        exp--;
    }
    if (exp >= 0xff)
        return ((__u32)sign << 31) | 0x7f800000;
    if (exp <= 0)
        return (__u32)sign << 31;
    return ((__u32)sign << 31) | ((__u32)exp << 23) | (mant & 0x7fffff);
}

static int gyro_sensor_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct pt_regs *sys;
    struct gyro_sensor_config config;
    unsigned long user_buf;
    size_t len;
    unsigned char *events;
    size_t offset;
    unsigned long flags;

    (void)ri;
    if (!regs)
        return 0;
    sys = (struct pt_regs *)regs->regs[0];
    if (!sys)
        return 0;

    user_buf = (unsigned long)sys->regs[1];
    len = (size_t)sys->regs[2];
    if (!user_buf || !len || len > GYRO_SENSOR_MAX_BYTES ||
        len % GYRO_SENSOR_EVENT_SIZE)
        return 0;

    spin_lock_irqsave(&gyro_sensor_lock, flags);
    config.enable = gyro_sensor.enabled;
    config.type_mask = gyro_sensor.type_mask;
    config.x_bits = gyro_sensor.x_bits;
    config.y_bits = gyro_sensor.y_bits;
    spin_unlock_irqrestore(&gyro_sensor_lock, flags);
    if (!config.enable)
        return 0;

    events = kmalloc(len, GFP_ATOMIC);
    if (!events)
        return 0;
    if (copy_from_user(events, (const void __user *)user_buf, len))
        goto out;

    for (offset = 0; offset < len; offset += GYRO_SENSOR_EVENT_SIZE) {
        __u32 type = *(__u32 *)(events + offset + 8);
        __u32 *x = (__u32 *)(events + offset + 24);
        __u32 *y = (__u32 *)(events + offset + 28);

        if ((type == GYRO_SENSOR_TYPE_GYRO &&
             (config.type_mask & GYRO_SENSOR_TYPE_GYRO)) ||
            (type == GYRO_SENSOR_TYPE_UNCALIBRATED &&
             (config.type_mask & GYRO_SENSOR_TYPE_UNCALIBRATED))) {
            *x = gyro_float_add_bits(*x, config.x_bits);
            *y = gyro_float_add_bits(*y, config.y_bits);
        }
    }
    if (copy_to_user((void __user *)user_buf, events, len))
        goto out;
out:
    kfree(events);
    return 0;
}

static int gyro_sensor_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    (void)ri;
    (void)regs;
    return 0;
}

static struct kretprobe gyro_sensor_probe = {
    .handler = gyro_sensor_ret,
    .entry_handler = gyro_sensor_entry,
    .maxactive = 64,
};

int gyro_sensor_enable(void)
{
    int ret;

    if (gyro_sensor_probe.kp.symbol_name)
        return 0;
    gyro_sensor_probe.kp.symbol_name = "__arm64_sys_sendto";
    ret = register_kretprobe(&gyro_sensor_probe);
    if (ret)
        gyro_sensor_probe.kp.symbol_name = NULL;
    return ret;
}

void gyro_sensor_disable(void)
{
    if (!gyro_sensor_probe.kp.symbol_name)
        return;
    unregister_kretprobe(&gyro_sensor_probe);
    gyro_sensor_probe.kp.symbol_name = NULL;
}

int gyro_sensor_configure(const struct gyro_sensor_config *config)
{
    unsigned long flags;

    if (!config)
        return -EINVAL;
    if (config->type_mask & ~(GYRO_SENSOR_TYPE_GYRO |
                              GYRO_SENSOR_TYPE_UNCALIBRATED))
        return -EINVAL;
    spin_lock_irqsave(&gyro_sensor_lock, flags);
    gyro_sensor.enabled = config->enable != 0;
    gyro_sensor.type_mask = config->type_mask ? config->type_mask :
                            (GYRO_SENSOR_TYPE_GYRO |
                             GYRO_SENSOR_TYPE_UNCALIBRATED);
    gyro_sensor.x_bits = config->x_bits;
    gyro_sensor.y_bits = config->y_bits;
    spin_unlock_irqrestore(&gyro_sensor_lock, flags);
    return 0;
}

__u32 gyro_sensor_capabilities(void)
{
    return GYRO_SENSOR_CAP_SENDTO;
}
