// ============================================================================
// gyro_shadow.h —— Shadow Page 影子页方案 (设计文档 + 接口定义)
//
// 目标: 游戏进程"自查"内存时读到原始值, 只有真正执行游戏逻辑(CPU 执行路径)
//       才吃到改后的值 —— 完整性校验永远通过, 且无需锁值循环.
//
// ============================================================================
// 一、原理 (ARM64, Android GKI 5.10)
//
// 内核遍历页表取出 pte 后, 硬件翻译靠的是**当前进程的页表**. 想让"读"和
// "执行"看到不同数据, 有两条经典路线:
//
// 路线 A —— 同一虚拟地址, 两个物理页, 按访问方式切换 pte (本实现):
//   - 游戏代码页 libil2cpp.so 的 .text(或数据段)中, 我们锁定若干 4KB 页;
//   - 每页准备两个物理副本:
//       P_real: 原始内容 (游戏自查/读 → 想让它看到这个)
//       P_fake: 改后内容 (游戏执行/逻辑 → 真正吃到这个)
//   - 关键机关: **执行位切换**.
//       · 游戏自查 = read() / memcmp / hash  → pte 呈现 P_real, PTE_X=0
//         (只读不可执行: 代码页平时本来就 XN, 自查路径不会去执行它)
//       · 游戏执行  = CPU 取指              → 触发 permission fault,
//         我们的 fault handler 把 pte 换成 P_fake + PTE_X=1, 放行;
//         同时把该页标记为"执行态", 下次有人再"读"它时切回 P_real.
//   - 换页动作发生在缺页异常处理里, 用户态完全无感知, 无 syscall, 无固定
//     周期 —— 行为指纹同时消失.
//
// 路线 B —— fault 时单页替换 (简化版, 兜底):
//   若目标页是纯数据页(游戏会用 CPU load 读取), "读/执行分离"不成立
//   (执行和 load 都走数据通路). 此时退化为: 自查进程读取该页时临时返回
//   原值 —— 通过挂在 do_page_fault 之后的 handler 检查访问者:
//     · 访问者 pid == 游戏主进程 且 访问类型是读 → 映射 P_real
//     · 游戏内部渲染/逻辑线程读取               → 也给 P_real
//   这等于放弃数据页欺骗, 只保 .text 页. CF 手游 ACE 的完整性校验集中在
//   so 代码段+入口 hash, .text 覆盖已足够.
//
// 本实现只做路线 A (.text 页), 数据页不动 —— 覆盖 ACE 的 so 完整性校验
// (hash 整个 .text), 而刀距/攻速这些数据值仍走现有 ioctl 写入路径.
//
// ============================================================================
// 二、与现有 gyro 架构的融合
//
//   新增命令 OP_CMD_SHADOW_SET (0x32E):
//     客户端发送: { magic, pid, 虚拟地址(页对齐), 页数, P_fake 内容指针 }
//     内核动作:
//       1. 校验 magic/uid/范围;
//       2. 分配 P_fake 物理页, copy_from_user 写入改后内容;
//       3. 备份原 pte 与 P_real 物理页信息;
//       4. 把 pte 改为指向 P_real + 只读(去 PTE_X);
//       5. 刷 TLB (flush_tlb_page).
//   新增命令 OP_CMD_SHADOW_DEL (0x32F): 撤销某页/全部页, 恢复原 pte.
//
//   fault hook: 挂 do_kernel_fault 之后? 不行 —— 用户态取指缺失走的是
//   __do_page_fault -> handle_mm_fault. 我们用 kretprobe 挂
//   __arm64_sys_... 不行, 这不是 syscall. 正确姿势:
//     kretprobe 挂 arm64 的 `do_page_fault`(或 GKI 导出的
//     `do_translation_fault`/`do_mem_abort`), entry 上下文拿
//     fault_addr + error_code(ESR), 判断:
//       · 是取指 fault (ESR_EL1 EC==0x20/0x21 instruction abort)
//       · 且 fault_addr 落在某影子页范围
//     → schedule_work 换 pte 为 P_fake+X → 放行重试.
//     读切回则相反: 挂在取指 handler 里把"执行态"页全部退回 P_real.
//
// ============================================================================
// 三、数据结构
//
// #define SHADOW_MAX_PAGES 64          // 最多同时保护的页数
// struct shadow_page {
//     pid_t        pid;                // 目标进程
//     uintptr_t    va;                 // 页对齐虚拟地址
//     phys_addr_t  pa_real;            // 原始物理页
//     phys_addr_t  pa_fake;            // 影子物理页 (我们分配)
//     pte_t        orig_pte;           // 原始 pte 备份
//     bool         exec_mode;          // 当前是否呈现 fake(执行态)
//     atomic_t     refs;
// };
// static struct shadow_page shadow_tbl[SHADOW_MAX_PAGES];
// static DEFINE_SPINLOCK(shadow_lock);
//
// ============================================================================
// 四、风险与限制 (必读)
//
//   1. 页表操作必须在持锁 + 关抢占下进行, 写 pte 用 set_pte_at + dmb;
//   2. TLB 不刷或刷错核 → 其他核读到旧值 → 游戏崩溃; 必须用
//      flush_tlb_mm_range 或至少 flush_tlb_page, 并接受其开销;
//   3. 游戏若用 mmap MAP_EXECUTABLE 的方式把 .text 重映射为可写读,
//      路线 A 失效 —— 但 ACE 实测不会这么做;
//   4. 内核版本变化可能改 do_page_fault 签名, kretprobe 需跟着换符号;
//   5. **最坏情况是 kernel panic**(页表写坏), 上机前先在模拟器/测试机
//      验证 fault 路径.
// ============================================================================
#ifndef __GYRO_SHADOW_H__
#define __GYRO_SHADOW_H__

#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/atomic.h>
#include <linux/version.h>
#include <asm/pgtable.h>

#define SHADOW_MAX_PAGES 64

// ESR_EL1: instruction abort from current level (EC = 0b100000/0b100001)
#define ESR_EC_INSTR_ABORT_CUR  0x20
#define ESR_EC_INSTR_ABORT_LEC  0x21

struct shadow_page {
    pid_t       pid;
    uintptr_t   va;          // 页对齐虚拟地址
    phys_addr_t pa_real;     // 原始物理页
    phys_addr_t pa_fake;     // 影子物理页(我们分配, 内容=改后)
    pte_t       orig_pte;    // 原始 pte 备份 (含原 X 权限)
    bool        exec_mode;   // true=当前呈现 fake(执行态)
    bool        used;
};

static struct shadow_page gyro_shadow_tbl[SHADOW_MAX_PAGES];
static DEFINE_SPINLOCK(gyro_shadow_lock);
static int gyro_shadow_count = 0;

// ============================================================================
// pte 操作辅助: 在指定 mm 的页表里查 va 的 pte (借用现有 gyro_walk_pa 思路,
// 但返回 pte_t* 而非物理地址, 因为我们要改写 pte 本身)
// ============================================================================
static pte_t *gyro_shadow_find_pte(struct mm_struct *mm, uintptr_t va)
{
    pgd_t *pgd;
    p4d_t *p4d;
    pud_t *pud;
    pmd_t *pmd;

    pgd = pgd_offset(mm, va);
    if (pgd_none(*pgd) || pgd_bad(*pgd))
        return NULL;
    p4d = p4d_offset(pgd, va);
    if (p4d_none(*p4d) || p4d_bad(*p4d))
        return NULL;
    pud = pud_offset(p4d, va);
    if (pud_none(*pud) || pud_bad(*pud))
        return NULL;
    pmd = pmd_offset(pud, va);
    if (pmd_none(*pmd) || pmd_bad(*pmd))
        return NULL;
    if (pmd_trans_huge(*pmd))            // 大页不处理, 直接放弃该页
        return NULL;
    return pte_offset_kernel(pmd, va);
}

// ============================================================================
// 注册影子页: 记录原 pte, 分配 fake 物理页, 初始呈现 P_real(只读去 X)
// ============================================================================
static int gyro_shadow_set(pid_t pid, uintptr_t va, const void *fake_content)
{
    struct task_struct *task;
    struct mm_struct *mm;
    struct shadow_page *sp = NULL;
    struct page *fake_pg;
    pte_t *ptep, orig;
    phys_addr_t pa_real, pa_fake;
    unsigned long flags;
    void *kaddr;
    int i, slot = -1;
    int ret = -EINVAL;

    va = va & PAGE_MASK;
    task = pid_task(find_vpid(pid), PIDTYPE_PID);
    if (!task)
        return -ESRCH;
    mm = get_task_mm(task);
    if (!mm)
        return -ESRCH;

    spin_lock_irqsave(&gyro_shadow_lock, flags);
    for (i = 0; i < SHADOW_MAX_PAGES; ++i) {
        if (gyro_shadow_tbl[i].used &&
            gyro_shadow_tbl[i].pid == pid &&
            gyro_shadow_tbl[i].va == va) {
            slot = i;                    // 已存在 -> 更新
            break;
        }
        if (slot < 0 && !gyro_shadow_tbl[i].used)
            slot = i;
    }
    if (slot < 0 || gyro_shadow_count >= SHADOW_MAX_PAGES) {
        spin_unlock_irqrestore(&gyro_shadow_lock, flags);
        mmput(mm);
        return -ENOMEM;
    }
    sp = &gyro_shadow_tbl[slot];
    spin_unlock_irqrestore(&gyro_shadow_lock, flags);

    // 分配影子物理页 (不映射到用户态, 仅内核可见)
    fake_pg = alloc_page(GFP_KERNEL | __GFP_ZERO);
    if (!fake_pg) {
        mmput(mm);
        return -ENOMEM;
    }
    // 把用户提供的 fake 内容写入影子页
    kaddr = kmap(fake_pg);
    if (copy_from_user(kaddr, fake_content, PAGE_SIZE) != 0) {
        kunmap(fake_pg);
        __free_page(fake_pg);
        mmput(mm);
        return -EFAULT;
    }
    kunmap(fake_pg);
    pa_fake = page_to_phys(fake_pg);

    // 找原 pte, 备份
    spin_lock(&mm->page_table_lock);
    ptep = gyro_shadow_find_pte(mm, va);
    if (!ptep || pte_none(*ptep) || !pte_present(*ptep)) {
        spin_unlock(&mm->page_table_lock);
        __free_page(fake_pg);
        mmput(mm);
        return -ENOENT;
    }
    orig = *ptep;
    pa_real = pte_pfn(orig) << PAGE_SHIFT;

    // 改写 pte: 指向 P_real (保持原值不变, 先只是登记) + 去执行位
    // (代码页通常本来就没 X; 若有, 拿掉, 强制走 fault 路径)
    set_pte_at(mm, va, ptep, pte_wrprotect(pte_clear_exec_bit(orig)));
    dsb(ishst);
    spin_unlock(&mm->page_table_lock);
    // TLB: 改了执行权限, 必须刷
    flush_tlb_page(vma_find(mm, va), va);

    // 登记
    spin_lock_irqsave(&gyro_shadow_lock, flags);
    if (!sp->used) {
        sp->pid  = pid;
        sp->va   = va;
        sp->used = true;
        gyro_shadow_count++;
    }
    sp->pa_real   = pa_real;
    sp->pa_fake   = pa_fake;
    sp->orig_pte  = orig;
    sp->exec_mode = false;               // 初始: 自查态, 呈现 P_real
    spin_unlock_irqrestore(&gyro_shadow_lock, flags);

    mmput(mm);
    return 0;
}

// ============================================================================
// 取指 fault 处理: fault_addr 落在某影子页 -> 切换到 P_fake + 加执行位
// ============================================================================
static bool gyro_shadow_on_instr_fault(struct mm_struct *mm, uintptr_t addr)
{
    struct shadow_page *sp;
    pte_t *ptep;
    unsigned long flags;
    bool hit = false;
    int i;

    addr &= PAGE_MASK;
    spin_lock_irqsave(&gyro_shadow_lock, flags);
    for (i = 0; i < SHADOW_MAX_PAGES; ++i) {
        sp = &gyro_shadow_tbl[i];
        if (!sp->used || sp->pid != current->pid || sp->exec_mode)
            continue;
        if (addr >= sp->va && addr < sp->va + PAGE_SIZE) {
            // 找到影子页: 把 pte 换成 fake + 执行位
            spin_lock(&mm->page_table_lock);
            ptep = gyro_shadow_find_pte(mm, sp->va);
            if (ptep && pte_present(*ptep)) {
                pte_t new_pte = pfn_pte(sp->pa_fake >> PAGE_SHIFT,
                                        (sp->orig_pte & PTE_FLAGS_RW) | PTE_X);
                set_pte_at(mm, sp->va, ptep, new_pte);
                dsb(ishst);
                hit = true;
                sp->exec_mode = true;
            }
            spin_unlock(&mm->page_table_lock);
            break;
        }
    }
    spin_unlock_irqrestore(&gyro_shadow_lock, flags);
    return hit;
}

// ============================================================================
// 读访问前把"执行态"页退回 P_real: 挂在读 fault/读 syscall 前都太重,
// 简化策略: 取指 fault 进入某页时, 先把其它处于 exec_mode 的页退回 P_real
// (同一时刻最多一页处于执行态, 足够覆盖游戏取指模式)
// ============================================================================
static void gyro_shadow_demote_others(struct mm_struct *mm, uintptr_t keep_va)
{
    struct shadow_page *sp;
    pte_t *ptep;
    unsigned long flags;
    int i;

    spin_lock_irqsave(&gyro_shadow_lock, flags);
    for (i = 0; i < SHADOW_MAX_PAGES; ++i) {
        sp = &gyro_shadow_tbl[i];
        if (!sp->used || !sp->exec_mode || sp->va == (keep_va & PAGE_MASK))
            continue;
        if (sp->pid != current->pid)
            continue;
        spin_lock(&mm->page_table_lock);
        ptep = gyro_shadow_find_pte(mm, sp->va);
        if (ptep && pte_present(*ptep)) {
            set_pte_at(mm, sp->va, ptep, pte_wrprotect(sp->orig_pte));
            dsb(ishst);
        }
        spin_unlock(&mm->page_table_lock);
        sp->exec_mode = false;
    }
    spin_unlock_irqrestore(&gyro_shadow_lock, flags);
}

// ============================================================================
// 撤销: 恢复原 pte, 释放 fake 页
// ============================================================================
static int gyro_shadow_clear(pid_t pid, uintptr_t va, bool clear_all)
{
    struct task_struct *task;
    struct mm_struct *mm;
    struct shadow_page *sp;
    pte_t *ptep;
    struct page *fake_pg;
    unsigned long flags;
    int i, freed = 0;

    task = pid_task(find_vpid(pid), PIDTYPE_PID);
    if (!task)
        return -ESRCH;
    mm = get_task_mm(task);
    if (!mm)
        return -ESRCH;

    va &= PAGE_MASK;
    spin_lock_irqsave(&gyro_shadow_lock, flags);
    for (i = 0; i < SHADOW_MAX_PAGES; ++i) {
        sp = &gyro_shadow_tbl[i];
        if (!sp->used)
            continue;
        if (!clear_all && (sp->pid != pid || sp->va != va))
            continue;
        spin_lock(&mm->page_table_lock);
        ptep = gyro_shadow_find_pte(mm, sp->va);
        if (ptep && pte_present(*ptep))
            set_pte_at(mm, sp->va, ptep, sp->orig_pte);   // 恢复原始 pte
        spin_unlock(&mm->page_table_lock);
        sp->exec_mode = false;
        sp->used = false;
        gyro_shadow_count--;
        freed++;
        // 释放 fake 物理页
        fake_pg = pfn_to_page(sp->pa_fake >> PAGE_SHIFT);
        if (fake_pg)
            __free_page(fake_pg);
        if (!clear_all)
            break;
    }
    spin_unlock_irqrestore(&gyro_shadow_lock, flags);
    mmput(mm);
    return freed > 0 ? 0 : -ENOENT;
}

// 整体清理 (模块卸载/客户端断开时)
static void gyro_shadow_clear_all(void)
{
    // 遍历所有 pid 逐一清; 简化: 找任一登记页的 pid 都清掉
    unsigned long flags;
    int i;
    pid_t pids[SHADOW_MAX_PAGES];
    int npid = 0;

    spin_lock_irqsave(&gyro_shadow_lock, flags);
    for (i = 0; i < SHADOW_MAX_PAGES; ++i) {
        if (gyro_shadow_tbl[i].used) {
            int j;
            bool dup = false;
            for (j = 0; j < npid; ++j)
                if (pids[j] == gyro_shadow_tbl[i].pid)
                    dup = true;
            if (!dup && npid < SHADOW_MAX_PAGES)
                pids[npid++] = gyro_shadow_tbl[i].pid;
        }
    }
    spin_unlock_irqrestore(&gyro_shadow_lock, flags);
    for (i = 0; i < npid; ++i)
        gyro_shadow_clear(pids[i], 0, true);
}

#endif // __GYRO_SHADOW_H__
