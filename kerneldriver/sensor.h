#ifndef GYRO_SENSOR_H
#define GYRO_SENSOR_H

#include <linux/types.h>

struct gyro_sensor_config {
    __u64 magic;
    __u32 enable;
    __u32 type_mask;
    __u32 x_bits;
    __u32 y_bits;
};

int gyro_sensor_enable(void);
void gyro_sensor_disable(void);
int gyro_sensor_configure(const struct gyro_sensor_config *config);
__u32 gyro_sensor_capabilities(void);

#endif
