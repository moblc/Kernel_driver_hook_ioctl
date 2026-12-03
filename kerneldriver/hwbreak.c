#include <linux/err.h>
#include <linux/errno.h>
#include <linux/hw_breakpoint.h>
#include <linux/kconfig.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/perf_event.h>
#include <linux/pid.h>
#include <linux/sched.h>
#include <linux/slab.h>

#include "hwbreak.h"
#include "kallsyms.h"

#ifndef __nocfi
#define __nocfi
#endif

#if IS_ENABLED(CONFIG_HAVE_HW_BREAKPOINT)

#define GYRO_HWBREAK_CAP_PERF (1U << 0)

typedef struct perf_event *(*gyro_register_hw_breakpoint_t)(
    struct perf_event_attr *attr, perf_overflow_handler_t triggered,
    void *context, struct task_struct *tsk);
typedef void (*gyro_unregister_hw_breakpoint_t)(struct perf_event *bp);

struct gyro_hwbreak_entry {
    struct list_head node;
    pid_t pid;
    unsigned long addr;
    struct perf_event *event;
};

static LIST_HEAD(gyro_hwbreak_list);
static DEFINE_MUTEX(gyro_hwbreak_mutex);
static gyro_register_hw_breakpoint_t gyro_register_hw_breakpoint;
static gyro_unregister_hw_breakpoint_t gyro_unregister_hw_breakpoint;

static void gyro_hwbreak_overflow(struct perf_event *event,
                                  struct perf_sample_data *data,
                                  struct pt_regs *regs)
{
    /* The list is intentionally the only state exposed to the control path. */
    (void)event;
    (void)data;
    (void)regs;
}

static int gyro_hwbreak_resolve(void)
{
    if (!gyro_register_hw_breakpoint)
        gyro_register_hw_breakpoint = (gyro_register_hw_breakpoint_t)
            gyro_lookup_symbol("register_user_hw_breakpoint");
    if (!gyro_unregister_hw_breakpoint)
        gyro_unregister_hw_breakpoint = (gyro_unregister_hw_breakpoint_t)
            gyro_lookup_symbol("unregister_hw_breakpoint");
    return gyro_register_hw_breakpoint && gyro_unregister_hw_breakpoint ?
           0 : -EOPNOTSUPP;
}

int __nocfi gyro_hwbreak_add(const struct gyro_hwbreak_request *request)
{
    struct gyro_hwbreak_entry *entry;
    struct task_struct *task;
    struct perf_event_attr attr;
    int ret = 0;

    if (!request || request->pid < 1 || !request->addr)
        return -EINVAL;
    if (request->len != HW_BREAKPOINT_LEN_1 &&
        request->len != HW_BREAKPOINT_LEN_2 &&
        request->len != HW_BREAKPOINT_LEN_4 &&
        request->len != HW_BREAKPOINT_LEN_8)
        return -EINVAL;
    if (request->type & ~(HW_BREAKPOINT_R | HW_BREAKPOINT_W |
                          HW_BREAKPOINT_X))
        return -EINVAL;

    mutex_lock(&gyro_hwbreak_mutex);
    if (gyro_hwbreak_resolve()) {
        ret = -EOPNOTSUPP;
        goto out_unlock;
    }
    list_for_each_entry(entry, &gyro_hwbreak_list, node) {
        if (entry->pid == request->pid && entry->addr == request->addr) {
            ret = -EEXIST;
            goto out_unlock;
        }
    }

    task = get_pid_task(find_vpid(request->pid), PIDTYPE_PID);
    if (!task) {
        ret = -ESRCH;
        goto out_unlock;
    }
    entry = kzalloc(sizeof(*entry), GFP_KERNEL);
    if (!entry) {
        put_task_struct(task);
        ret = -ENOMEM;
        goto out_unlock;
    }

    hw_breakpoint_init(&attr);
    attr.bp_addr = request->addr;
    attr.bp_len = request->len;
    attr.bp_type = request->type ? request->type : HW_BREAKPOINT_X;
    entry->event = gyro_register_hw_breakpoint(&attr,
                                               gyro_hwbreak_overflow,
                                               entry, task);
    put_task_struct(task);
    if (IS_ERR(entry->event)) {
        ret = PTR_ERR(entry->event);
        kfree(entry);
        goto out_unlock;
    }
    INIT_LIST_HEAD(&entry->node);
    entry->pid = request->pid;
    entry->addr = request->addr;
    list_add_tail(&entry->node, &gyro_hwbreak_list);
out_unlock:
    mutex_unlock(&gyro_hwbreak_mutex);
    return ret;
}

int __nocfi gyro_hwbreak_del(__s32 pid, __u64 addr)
{
    struct gyro_hwbreak_entry *entry;

    mutex_lock(&gyro_hwbreak_mutex);
    list_for_each_entry(entry, &gyro_hwbreak_list, node) {
        if (entry->pid == pid && entry->addr == addr) {
            list_del(&entry->node);
            if (gyro_unregister_hw_breakpoint)
                gyro_unregister_hw_breakpoint(entry->event);
            kfree(entry);
            mutex_unlock(&gyro_hwbreak_mutex);
            return 0;
        }
    }
    mutex_unlock(&gyro_hwbreak_mutex);
    return -ENOENT;
}

void __nocfi gyro_hwbreak_clear(void)
{
    struct gyro_hwbreak_entry *entry;
    struct gyro_hwbreak_entry *tmp;

    mutex_lock(&gyro_hwbreak_mutex);
    list_for_each_entry_safe(entry, tmp, &gyro_hwbreak_list, node) {
        list_del(&entry->node);
        if (gyro_unregister_hw_breakpoint)
            gyro_unregister_hw_breakpoint(entry->event);
        kfree(entry);
    }
    mutex_unlock(&gyro_hwbreak_mutex);
}

__u32 gyro_hwbreak_capabilities(void)
{
    return GYRO_HWBREAK_CAP_PERF;
}

#else

int gyro_hwbreak_add(const struct gyro_hwbreak_request *request)
{
    return -EOPNOTSUPP;
}

int gyro_hwbreak_del(__s32 pid, __u64 addr)
{
    return -EOPNOTSUPP;
}

void gyro_hwbreak_clear(void)
{
}

__u32 gyro_hwbreak_capabilities(void)
{
    return 0;
}

#endif
