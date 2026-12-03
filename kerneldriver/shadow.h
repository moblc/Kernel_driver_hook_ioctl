#ifndef GYRO_SHADOW_H
#define GYRO_SHADOW_H

#include <linux/types.h>

#define GYRO_SHADOW_MAX_REGS 16
#define GYRO_SHADOW_MAX_HITS 16

struct gyro_shadow_request {
    __u64 magic;
    __s32 pid;
    __u32 reg_count;
    __u64 addr;
    __u32 reg_index[GYRO_SHADOW_MAX_REGS];
    __u32 reserved0;
    __u64 reg_value[GYRO_SHADOW_MAX_REGS];
    __u32 fp_reg_count;
    __u32 fp_reg_index[GYRO_SHADOW_MAX_REGS];
    __u64 fp_reg_value[GYRO_SHADOW_MAX_REGS];
    __u32 hit_count;
    __u32 reserved1;
    __u64 hit_pc[GYRO_SHADOW_MAX_HITS];
};

int gyro_shadow_enable(bool install_fault_probe);
void gyro_shadow_disable(void);
int gyro_shadow_add(const struct gyro_shadow_request *request);
int gyro_shadow_del(__s32 pid, __u64 addr);
int gyro_shadow_get_hits(struct gyro_shadow_request *request);
__u32 gyro_shadow_capabilities(void);

#endif
