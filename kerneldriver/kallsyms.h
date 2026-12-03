#ifndef GYRO_KALLSYMS_H
#define GYRO_KALLSYMS_H

#include <linux/types.h>

#ifndef __nocfi
#define __nocfi
#endif

/* Resolve non-exported kernel helpers without retaining a permanent probe. */
unsigned long gyro_lookup_symbol(const char *name);

#endif
