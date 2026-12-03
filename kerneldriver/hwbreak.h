#ifndef GYRO_HWBREAK_H
#define GYRO_HWBREAK_H

#include <linux/types.h>

struct gyro_hwbreak_request {
    __u64 magic;
    __s32 pid;
    __u32 type;
    __u32 len;
    __u32 reserved;
    __u64 addr;
};

int gyro_hwbreak_add(const struct gyro_hwbreak_request *request);
int gyro_hwbreak_del(__s32 pid, __u64 addr);
void gyro_hwbreak_clear(void);
__u32 gyro_hwbreak_capabilities(void);

#endif
