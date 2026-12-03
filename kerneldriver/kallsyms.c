#include <linux/kprobes.h>
#include <linux/errno.h>
#include <linux/mutex.h>
#include <linux/string.h>

#include "kallsyms.h"

typedef unsigned long (*gyro_kallsyms_lookup_t)(const char *name);

static DEFINE_MUTEX(gyro_kallsyms_lock);
static gyro_kallsyms_lookup_t gyro_kallsyms_lookup;

static int gyro_resolve_kallsyms_locked(void)
{
    struct kprobe kp = {0};
    int ret;

    if (gyro_kallsyms_lookup)
        return 0;

    kp.symbol_name = "kallsyms_lookup_name";
    ret = register_kprobe(&kp);
    if (ret)
        return ret;

    gyro_kallsyms_lookup = (gyro_kallsyms_lookup_t)kp.addr;
    unregister_kprobe(&kp);
    return gyro_kallsyms_lookup ? 0 : -ENOENT;
}

unsigned long __nocfi gyro_lookup_symbol(const char *name)
{
    unsigned long address = 0;

    if (!name || !*name)
        return 0;

    mutex_lock(&gyro_kallsyms_lock);
    if (gyro_resolve_kallsyms_locked() == 0)
        address = gyro_kallsyms_lookup(name);
    mutex_unlock(&gyro_kallsyms_lock);
    return address;
}
