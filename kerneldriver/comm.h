#include <linux/slab.h>
#include <linux/random.h>
#include <linux/string.h>

// ============================================================================
// ABI 定义 (gyro 伪装风格, 两级唤醒方案)
// 用户态 MemWriteTool/jni/driver.hpp 必须同步: 命令号 + MEM_MAGIC
//
// 冷通道 (常驻, 挂 arm_symbol, 默认 __arm64_sys_getrandom):
//   客户端 syscall(getrandom, &{magic, sub}, 16, 0)
//   sub=1 唤醒热通道 / sub=2 休眠热通道
// 热通道 (按需, 挂 hook_symbol, 默认 __arm64_sys_ioctl):
//   0x7EA 握手 / 0x7EB 能力 / 0x32A 写 / 0x32B 预留 / 0x32C 读 / 0x32D 模块基址
//   握手参数为 {magic, GYRO_ABI_VERSION, 0}，无效请求按普通 ioctl 放行。
//   空闲 arm_timeout_sec 秒后自动 unregister (检测窗口仅剩使用中的数秒)
// ============================================================================
#ifndef OP_CMD_HANDSHAKE
#define OP_CMD_HANDSHAKE 0x7EA
#endif
#ifndef OP_CMD_WRITE
#define OP_CMD_WRITE     0x32A
#endif
#ifndef OP_CMD_WATCH
#define OP_CMD_WATCH     0x32B
#endif
#ifndef OP_CMD_READ
#define OP_CMD_READ      0x32C
#endif
#ifndef OP_CMD_MODBASE
#define OP_CMD_MODBASE   0x32D
#endif
#ifndef MEM_MAGIC
#define MEM_MAGIC        0x6B395C4F1A2DE7ULL   // 每版随机
#endif
#define GYRO_ABI_VERSION 2
#define MEM_MAX_RW       0x100000              // 单次读写上限 1MB

#define GYRO_SUB_ARM     1   // 冷通道: 唤醒热通道
#define GYRO_SUB_DISARM  2   // 冷通道: 休眠热通道
#define GYRO_SUB_PING    3   // 冷通道: 心跳续期(不改变热通道状态)

/* Commands copied from the 5.10 payload are kept in a separate range. */
#define OP_CMD_CAPS          0x7EB
#define OP_CMD_SHADOW_ADD    0x7EC
#define OP_CMD_SHADOW_DEL    0x7ED
#define OP_CMD_SHADOW_HITS   0x7EE
#define OP_CMD_HIDE_GPU      786
#define OP_CMD_GYRO_CONFIG   888
#define OP_CMD_HWBP_ADD      0x7F0
#define OP_CMD_HWBP_DEL      0x7F1

typedef struct _GYRO_XFER {
    uint64_t  magic;      // 必须等于 MEM_MAGIC, 否则忽略
    pid_t     pid;
    uintptr_t addr;
    void*     buffer;
    size_t    size;
} GYRO_XFER, *PGYRO_XFER;

typedef struct _GYRO_HANDSHAKE {
    uint64_t magic;
    uint32_t version;
    uint32_t reserved;
} GYRO_HANDSHAKE, *PGYRO_HANDSHAKE;

typedef struct _GYRO_MODQ {
    uint64_t  magic;
    pid_t     pid;
    char*     name;
    uintptr_t base;
} GYRO_MODQ, *PGYRO_MODQ;

typedef struct _GYRO_ARM {
    uint64_t  magic;      // 必须等于 MEM_MAGIC
    uint64_t  sub;       // GYRO_SUB_ARM / GYRO_SUB_DISARM
} GYRO_ARM, *PGYRO_ARM;

typedef struct _GYRO_CAPS {
    uint64_t magic;
    uint32_t version;
    uint32_t memory_mode;
    uint32_t features;
    uint32_t reserved;
} GYRO_CAPS, *PGYRO_CAPS;

typedef struct _GYRO_GPU_HIDE {
    uint64_t magic;
    pid_t pid;
} GYRO_GPU_HIDE, *PGYRO_GPU_HIDE;

typedef struct _GYRO_HWBP {
    uint64_t magic;
    pid_t pid;
    uint32_t type;
    uint32_t len;
    uint32_t reserved;
    uint64_t addr;
} GYRO_HWBP, *PGYRO_HWBP;
