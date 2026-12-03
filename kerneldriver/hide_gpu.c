#include <linux/debugfs.h>
#include <linux/dcache.h>
#include <linux/errno.h>
#include <linux/kconfig.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/module.h>
#include <linux/spinlock.h>

#include "hide_gpu.h"

/* The middle directory varies by Mali/Android build, so keep it configurable. */
static char *gyro_gpu_debugfs_root = "mali0";
module_param_named(gpu_debugfs_root, gyro_gpu_debugfs_root, charp, 0600);
static char *gyro_gpu_debugfs_group = "";
module_param_named(gpu_debugfs_group, gyro_gpu_debugfs_group, charp, 0600);

#define GYRO_HIDE_GPU_CAP_DEBUGFS (1U << 0)

int gyro_hide_gpu_pid(__s32 pid)
{
#if !IS_ENABLED(CONFIG_DEBUG_FS)
    return -EOPNOTSUPP;
#else
    struct dentry *root;
    struct dentry *group;
    struct dentry *target;
    char pid_name[16];

    if (pid < 1 || !gyro_gpu_debugfs_root || !*gyro_gpu_debugfs_root)
        return -EINVAL;

    root = debugfs_lookup(gyro_gpu_debugfs_root, NULL);
    if (!root)
        return -ENOENT;
    group = root;
    if (gyro_gpu_debugfs_group && *gyro_gpu_debugfs_group) {
        group = debugfs_lookup(gyro_gpu_debugfs_group, root);
        if (!group) {
            dput(root);
            return -ENOENT;
        }
    }
    scnprintf(pid_name, sizeof(pid_name), "%d", pid);
    target = debugfs_lookup(pid_name, group);
    if (!target) {
        if (group != root)
            dput(group);
        dput(root);
        return -ENOENT;
    }

    /* Remove only the directory index entry; the dentry remains refcounted. */
    spin_lock(&group->d_lock);
    if (!list_empty(&target->d_child))
        list_del_init(&target->d_child);
    spin_unlock(&group->d_lock);

    dput(target);
    if (group != root)
        dput(group);
    dput(root);
    return 0;
#endif
}

__u32 gyro_hide_gpu_capabilities(void)
{
    return GYRO_HIDE_GPU_CAP_DEBUGFS;
}
