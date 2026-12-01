// ============================================================================
// gyro_shadow.h —— Shadow Page 影子页 (ARM64 5.10 修正版)
//
// 修正:
//   - pte_clear_exec_bit/PTE_X/PTE_FLAGS_RW 是 x86 宏 → 改 arm64 PTE_UXN
//   - vma_find() 5.10 不存在 → find_vma()
//   - set_pte_at() 在 CONFIG_ARM64_MTE 内核内联引入未导出的 mte_sync_tags
//     → modpost 报 undefined; 全部改 set_pte() (纯写入, 零外部符号)
//   - pte 切换后必须 flush_tlb_page (按 ASID+地址 IS 广播),
//     否则取指重试命中缓存的旧权限条目 → 死循环 instruction abort
// ============================================================================
#ifndef __GYRO_SHADOW_H__
#define __GYRO_SHADOW_H__

#include <linux/mm.h>
#include <linux/highmem.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/atomic.h>
#include <linux/version.h>
#include <asm/pgtable.h>
#include <asm/tlbflush.h>
#include <asm/memory.h>

#define SHADOW_MAX_PAGES 64

// ARM64 PTE: PFN 在 bits[51:12] (48位PA), 用户执行禁止位 = PTE_UXN (bit 54)
#define GYRO_PTE_PFN_MASK (((1UL << 48) - 1) & ~((unsigned long)PAGE_SIZE - 1))

// ESR_EL1: instruction abort (EC = 0x20/0x21)
#define ESR_EC_INSTR_ABORT_CUR  0x20
#define ESR_EC_INSTR_ABORT_LEC  0x21

struct shadow_page {
    pid_t       pid;
    uintptr_t   va;          // 页对齐虚拟地址
    phys_addr_t pa_real;     // 原始物理页
    phys_addr_t pa_fake;     // 影子物理页
    pte_t       orig_pte;    // 原始 pte (未加 UXN 前的备份)
    bool        exec_mode;   // true=当前呈现 fake
    bool        used;
};

static struct shadow_page gyro_shadow_tbl[SHADOW_MAX_PAGES];
static DEFINE_SPINLOCK(gyro_shadow_lock);
static int gyro_shadow_count = 0;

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
    if (pmd_none(*pmd) || pmd_bad(*pmd) || pmd_trans_huge(*pmd))
        return NULL;
    return pte_offset_kernel(pmd, va);
}

// 注册影子页: 备份原 pte → 原页 + PTE_UXN(用户执行禁止) → 执行时触发 fault
static int gyro_shadow_set(pid_t pid, uintptr_t va, const void __user *fake_content)
{
    struct task_struct *task;
    struct mm_struct *mm;
    struct shadow_page *sp = NULL;
    struct page *fake_pg;
    pte_t *ptep, orig;
    unsigned long flags;
    void *kaddr;
    int i, slot = -1;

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
            slot = i;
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

    // 分配影子物理页, 写入 fake 内容 (arm64 无 highmem, kmap 即直映射)
    fake_pg = alloc_page(GFP_KERNEL | __GFP_ZERO);
    if (!fake_pg) {
        mmput(mm);
        return -ENOMEM;
    }
    kaddr = kmap(fake_pg);
    if (copy_from_user(kaddr, fake_content, PAGE_SIZE) != 0) {
        kunmap(fake_pg);
        __free_page(fake_pg);
        mmput(mm);
        return -EFAULT;
    }
    kunmap(fake_pg);

    spin_lock(&mm->page_table_lock);
    ptep = gyro_shadow_find_pte(mm, va);
    if (!ptep || pte_none(*ptep) || !pte_present(*ptep)) {
        spin_unlock(&mm->page_table_lock);
        __free_page(fake_pg);
        mmput(mm);
        return -ENOENT;
    }
    orig = *ptep;
    sp->orig_pte = orig;                        // 备份原始 pte (未加 UXN)
    // 改写: 原物理页 + PTE_UXN → 用户态执行到此页触发 instruction abort
    // set_pte_at 在 MTE 内核会内联 mte_sync_tags(未导出) → 用 set_pte
    set_pte(ptep, __pte(pte_val(orig) | PTE_UXN));
    dsb(ishst);
    spin_unlock(&mm->page_table_lock);

    // 刷 TLB (必须, 否则其他核还带着旧的执行权限)
    {
        struct vm_area_struct *vma = find_vma(mm, va);
        if (vma)
            flush_tlb_page(vma, va);
    }

    spin_lock_irqsave(&gyro_shadow_lock, flags);
    if (!sp->used) {
        sp->pid  = pid;
        sp->va   = va;
        sp->used = true;
        gyro_shadow_count++;
    }
    sp->pa_real   = (pte_val(orig) & GYRO_PTE_PFN_MASK);
    sp->pa_fake   = page_to_phys(fake_pg);
    sp->exec_mode = false;
    spin_unlock_irqrestore(&gyro_shadow_lock, flags);

    mmput(mm);
    return 0;
}

// 取指 fault: 切换到 P_fake + 去掉 UXN; 先把其它执行态页退回 P_real
static bool gyro_shadow_on_instr_fault(struct mm_struct *mm, uintptr_t addr)
{
    struct shadow_page *sp, *target = NULL;
    pte_t *ptep;
    unsigned long flags;
    int i;

    addr &= PAGE_MASK;
    spin_lock_irqsave(&gyro_shadow_lock, flags);
    // 1. 找目标页 (必须是本进程 + 未处于执行态)
    for (i = 0; i < SHADOW_MAX_PAGES; ++i) {
        sp = &gyro_shadow_tbl[i];
        if (!sp->used || sp->pid != current->pid || sp->exec_mode)
            continue;
        if (sp->va == addr) {
            target = sp;
            break;
        }
    }
    if (!target) {
        spin_unlock_irqrestore(&gyro_shadow_lock, flags);
        return false;   // 非影子页 fault → 交给内核原路径
    }
    // 2. 退回其它处于执行态的页 (保自查干净)
    for (i = 0; i < SHADOW_MAX_PAGES; ++i) {
        sp = &gyro_shadow_tbl[i];
        if (!sp->used || !sp->exec_mode || sp == target)
            continue;
        if (sp->pid != current->pid)
            continue;
        spin_lock(&mm->page_table_lock);
        ptep = gyro_shadow_find_pte(mm, sp->va);
        if (ptep && pte_present(*ptep)) {
            set_pte(ptep, sp->orig_pte);
            dsb(ishst);
        }
        spin_unlock(&mm->page_table_lock);
        sp->exec_mode = false;
        // 刷 TLB: 执行态页退回 P_real 后, 旧执行条目必须失效
        {
            struct vm_area_struct *vma = find_vma(mm, sp->va);
            if (vma)
                flush_tlb_page(vma, sp->va);
        }
    }
    // 3. 切目标页到 P_fake + 恢复执行权限
    spin_lock(&mm->page_table_lock);
    ptep = gyro_shadow_find_pte(mm, target->va);
    if (ptep && pte_present(*ptep)) {
        pte_t new_pte = __pte(
            ((pte_val(target->orig_pte) & ~GYRO_PTE_PFN_MASK) |
             (target->pa_fake & GYRO_PTE_PFN_MASK)) & ~PTE_UXN);
        set_pte(ptep, new_pte);
        dsb(ishst);
        spin_unlock(&mm->page_table_lock);
        // 刷 TLB: 否则取指重试命中缓存的 UXN 条目 → 死循环 abort
        {
            struct vm_area_struct *vma = find_vma(mm, target->va);
            if (vma)
                flush_tlb_page(vma, target->va);
        }
        target->exec_mode = true;
        spin_unlock_irqrestore(&gyro_shadow_lock, flags);
        return true;
    }
    spin_unlock(&mm->page_table_lock);
    spin_unlock_irqrestore(&gyro_shadow_lock, flags);
    return false;
}

// 撤销: 恢复原 pte, 释放 fake 页 (clear_all=true 时 va 忽略)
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
        if (ptep && pte_present(*ptep)) {
            set_pte(ptep, sp->orig_pte);
            dsb(ishst);
        }
        spin_unlock(&mm->page_table_lock);
        // 刷 TLB: 恢复原 pte 后旧条目失效
        {
            struct vm_area_struct *vma = find_vma(mm, sp->va);
            if (vma)
                flush_tlb_page(vma, sp->va);
        }
        fake_pg = pfn_to_page(sp->pa_fake >> PAGE_SHIFT);
        sp->exec_mode = false;
        sp->used = false;
        gyro_shadow_count--;
        freed++;
        if (fake_pg && pfn_valid(sp->pa_fake >> PAGE_SHIFT))
            __free_page(fake_pg);
        if (!clear_all)
            break;
    }
    spin_unlock_irqrestore(&gyro_shadow_lock, flags);
    mmput(mm);
    return freed > 0 ? 0 : -ENOENT;
}

static void gyro_shadow_clear_all(void)
{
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
