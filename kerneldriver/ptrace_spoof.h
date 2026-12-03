#ifndef GYRO_PTRACE_SPOOF_H
#define GYRO_PTRACE_SPOOF_H

#include <linux/types.h>

int gyro_ptrace_spoof_enable(void);
void gyro_ptrace_spoof_disable(void);
__u32 gyro_ptrace_capabilities(void);

#endif
