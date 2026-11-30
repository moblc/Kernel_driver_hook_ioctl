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
//   0x7EA 握手 / 0x32A 写 / 0x32B 预留 / 0x32C 读 / 0x32D 模块基址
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
#ifndef OP_CMD_SHADOW_SET
#define OP_CMD_SHADOW_SET 0x32E   // 影子页注册: {magic,pid,va(页对齐),fake_ptr,count}
#endif
#ifndef OP_CMD_SHADOW_DEL
#define OP_CMD_SHADOW_DEL 0x32F   // 影子页撤销: {magic,pid,va(0=全部),0,0}
#endif
#ifndef OP_CMD_SENDTO_FILTER
#define OP_CMD_SENDTO_FILTER 0x330 // sendto 过滤模式: {magic,ptr,len(0=禁用)}
#endif
#ifndef OP_CMD_HWBP_SET
#define OP_CMD_HWBP_SET 0x331     // 硬件断点锁值: {magic,pid,addr,value8,len}
#endif
#ifndef OP_CMD_HWBP_DEL
#define OP_CMD_HWBP_DEL 0x332     // 硬件断点撤销: {magic,pid,addr(0=全部),0,0}
#endif
#ifndef OP_CMD_TEXT_PATCH
#define OP_CMD_TEXT_PATCH 0x333   // 内核文本补丁: {magic,addr,insn_ptr(4字节),0}
#endif
#ifndef OP_CMD_TEXT_RESTORE
#define OP_CMD_TEXT_RESTORE 0x334 // 补丁恢复: {magic,addr,0,0,0}
#endif
#ifndef MEM_MAGIC
#define MEM_MAGIC        0x6B395C4F1A2DE7ULL   // 每版随机
#endif
#define MEM_MAX_RW       0x100000              // 单次读写上限 1MB

#define GYRO_SUB_ARM     1   // 冷通道: 唤醒热通道
#define GYRO_SUB_DISARM  2   // 冷通道: 休眠热通道
#define GYRO_SUB_PING    3   // 冷通道: 心跳续期(不改变热通道状态)

typedef struct _GYRO_XFER {
    uint64_t  magic;      // 必须等于 MEM_MAGIC, 否则忽略
    pid_t     pid;
    uintptr_t addr;
    void*     buffer;
    size_t    size;
} GYRO_XFER, *PGYRO_XFER;

typedef struct _GYRO_MODQ {
    uint64_t  magic;
    pid_t     pid;
    char*     name;
    uintptr_t base;
} GYRO_MODQ, *PGYRO_MODQ;

typedef struct _GYRO_SHADOW {
    uint64_t  magic;
    pid_t     pid;
    uintptr_t va;          // 页对齐虚拟地址 (0 = clear all)
    void*     fake_ptr;    // 用户态指针: 改后内容 (PAGE_SIZE 字节), set 时有效
    uint64_t  count;       // 一次注册的页数 (地址连续, 当前版只支持 1)
} GYRO_SHADOW, *PGYRO_SHADOW;

typedef struct _GYRO_ARM {
    uint64_t  magic;      // 必须等于 MEM_MAGIC
    uint64_t  sub;       // GYRO_SUB_ARM / GYRO_SUB_DISARM
} GYRO_ARM, *PGYRO_ARM;
