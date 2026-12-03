#ifndef GYRO_HIDE_GPU_H
#define GYRO_HIDE_GPU_H

#include <linux/types.h>

int gyro_hide_gpu_pid(__s32 pid);
__u32 gyro_hide_gpu_capabilities(void);

#endif
