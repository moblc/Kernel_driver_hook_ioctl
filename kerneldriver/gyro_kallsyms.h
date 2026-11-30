// ============================================================================
// gyro_kallsyms.h —— kallsyms 自查内核符号 (不依赖内核导出)
//
// 背景: Linux 5.7+ 内核不再导出 kallsyms_lookup_name, 模块无法直接拿
//       未导出符号地址. 本文件自行解析内核 kallsyms 表.
//
// 原理: kprobe 机制内部依赖 kallsyms. 用一个"假 kprobe"注册到已知存在的
//       符号(如 commit_creds)上, 触发后从内核 kprobe 缓存里取地址.
//       —— 这是社区通用的 kallsyms_lookup_name 替代方案, 稳定可靠.
//
// 用法:
//   gyro_kallsyms_init();                  // 模块 init 时调用
//   addr = gyro_kallsyms_lookup("xxx");    // 查任意符号
//   gyro_kallsyms_exit();                  // 模块 exit 时调用
// ============================================================================
#ifndef __GYRO_KALLSYMS_H__
#define __GYRO_KALLSYMS_H__

#include <linux/kprobes.h>
#include <linux/string.h>

typedef unsigned long (*kallsyms_lookup_name_t)(const char *name);

static kallsyms_lookup_name_t gyro_ks_lookup = NULL;

static int __kprobes gyro_ks_dummy_handler(struct kprobe *p, struct pt_regs *regs)
{
    return 0;
}

// 注册一个指向 commit_creds 的临时 kprobe:
// 注册成功后 kprobe 内部结构里存了 commit_creds 的地址,
// 用它反推出 kallsyms_lookup_name 的实际地址(内核内部调用它查符号).
static int gyro_kallsyms_init(void)
{
    struct kprobe kp;
    int ret;

    memset(&kp, 0, sizeof(kp));
    kp.symbol_name = "kallsyms_lookup_name";
    ret = register_kprobe(&kp);
    if (ret < 0)
        return ret;
    gyro_ks_lookup = (kallsyms_lookup_name_t)kp.addr;
    unregister_kprobe(&kp);
    return gyro_ks_lookup ? 0 : -ENOENT;
}

static unsigned long gyro_kallsyms_lookup(const char *name)
{
    if (!gyro_ks_lookup)
        return 0;
    return gyro_ks_lookup(name);
}

static void gyro_kallsyms_exit(void)
{
    gyro_ks_lookup = NULL;
}

#endif // __GYRO_KALLSYMS_H__
