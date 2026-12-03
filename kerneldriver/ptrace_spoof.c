#include <linux/elf.h>
#include <linux/uio.h>
#include <linux/kprobes.h>
#include <linux/module.h>
#include <linux/ptrace.h>
#include <linux/uaccess.h>

#include <asm/ptrace.h>

#include "ptrace_spoof.h"

#ifndef NT_ARM_HW_BREAK
#define NT_ARM_HW_BREAK 0x402
#endif
#ifndef NT_ARM_HW_WATCH
#define NT_ARM_HW_WATCH 0x403
#endif
#ifndef PTRACE_GETREGSET
#define PTRACE_GETREGSET 0x4204
#endif
#ifndef PTRACE_SETREGSET
#define PTRACE_SETREGSET 0x4205
#endif

#define GYRO_PTRACE_CAP_REGSET (1U << 0)

/* 0 means every caller; a positive value limits spoofing to one TGID. */
static int ptrace_spoof_tgid;
module_param_named(ptrace_spoof_tgid, ptrace_spoof_tgid, int, 0600);

struct gyro_ptrace_instance {
    bool handled;
    bool rewrite_output;
    void __user *output;
    size_t output_len;
};

static bool gyro_ptrace_target_allowed(void)
{
    return ptrace_spoof_tgid <= 0 || ptrace_spoof_tgid == task_tgid_nr(current);
}

static int gyro_ptrace_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct gyro_ptrace_instance *state = (struct gyro_ptrace_instance *)ri->data;
    struct pt_regs *sys;
    struct iovec iov;
    unsigned long request;
    unsigned long addr;
    unsigned long data;
    size_t clear_len;
    static const unsigned char zeroes[64];

    if (!state)
        return 0;
    state->handled = false;
    state->rewrite_output = false;
    state->output = NULL;
    state->output_len = 0;
    if (!regs || !gyro_ptrace_target_allowed())
        return 0;

    sys = (struct pt_regs *)regs->regs[0];
    if (!sys)
        return 0;
    request = sys->regs[0];
    addr = sys->regs[2];
    data = sys->regs[3];
    if (addr != NT_ARM_HW_BREAK && addr != NT_ARM_HW_WATCH)
        return 0;
    if (request != PTRACE_GETREGSET && request != PTRACE_SETREGSET)
        return 0;
    if (!data || copy_from_user(&iov, (const void __user *)data, sizeof(iov)))
        return 0;
    if (!iov.iov_base || iov.iov_len < sizeof(__u64))
        return 0;

    clear_len = min_t(size_t, iov.iov_len, 264);
    if (request == PTRACE_GETREGSET) {
        void __user *output = iov.iov_base;

        /* Keep the visible debug state empty, including the count header. */
        while (clear_len) {
            size_t chunk = min_t(size_t, clear_len, sizeof(zeroes));
            if (copy_to_user(iov.iov_base, zeroes, chunk))
                return 0;
            iov.iov_base = (char __user *)iov.iov_base + chunk;
            clear_len -= chunk;
        }
        state->rewrite_output = true;
        state->output = output;
        state->output_len = min_t(size_t, iov.iov_len, 264);
    }
    state->handled = true;
    return 0;
}

static int gyro_ptrace_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct gyro_ptrace_instance *state = (struct gyro_ptrace_instance *)ri->data;
    static const unsigned char zeroes[64];
    size_t remaining;

    if (!state || !state->handled || !regs)
        return 0;
    if (state->rewrite_output && state->output && state->output_len) {
        void __user *dst = state->output;
        remaining = state->output_len;
        while (remaining) {
            size_t chunk = min_t(size_t, remaining, sizeof(zeroes));
            if (copy_to_user(dst, zeroes, chunk))
                break;
            dst = (char __user *)dst + chunk;
            remaining -= chunk;
        }
    }
    /* __arm64_sys_ptrace returns through x0 in the wrapper register set. */
    regs->regs[0] = 0;
    return 0;
}

static struct kretprobe gyro_ptrace_probe = {
    .handler = gyro_ptrace_ret,
    .entry_handler = gyro_ptrace_entry,
    .data_size = sizeof(struct gyro_ptrace_instance),
    .maxactive = 64,
};

int gyro_ptrace_spoof_enable(void)
{
    int ret;

    if (gyro_ptrace_probe.kp.symbol_name)
        return 0;
    gyro_ptrace_probe.kp.symbol_name = "__arm64_sys_ptrace";
    ret = register_kretprobe(&gyro_ptrace_probe);
    if (ret)
        gyro_ptrace_probe.kp.symbol_name = NULL;
    return ret;
}

void gyro_ptrace_spoof_disable(void)
{
    if (!gyro_ptrace_probe.kp.symbol_name)
        return;
    unregister_kretprobe(&gyro_ptrace_probe);
    gyro_ptrace_probe.kp.symbol_name = NULL;
}

__u32 gyro_ptrace_capabilities(void)
{
    return GYRO_PTRACE_CAP_REGSET;
}
