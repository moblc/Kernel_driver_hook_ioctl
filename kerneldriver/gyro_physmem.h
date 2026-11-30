// ============================================================================
// gyro_physmem.h —— 多路径物理读写 (ARM64 5.10 修正版)
//
// 修正:
//   - kmap_local_page 是 5.11+ API → arm64 无 highmem, 用 page_address
//   - 去掉 4KB 栈缓冲 → 各路径直接 copy_to/from_user
//   - 补 linux/vmalloc.h (vmap)
// ============================================================================
#ifndef __GYRO_PHYSMEM_H__
#define __GYRO_PHYSMEM_H__

#include <linux/mm.h>
#include <linux/highmem.h>
#include <linux/io.h>
#include <linux/vmalloc.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#include <asm/pgtable.h>

// 路径 1: 经目标进程页表拿 page → page_address (arm64 全内存线性映射)
static bool gyro_chunk_via_pte(struct mm_struct *mm, uintptr_t va,
                               void *user_buf, size_t len, bool write)
{
    pgd_t *pgd;
    p4d_t *p4d;
    pud_t *pud;
    pmd_t *pmd;
    pte_t *ptep;
    struct page *pg;
    void *kaddr;

    pgd = pgd_offset(mm, va);
    if (pgd_none(*pgd) || pgd_bad(*pgd))
        return false;
    p4d = p4d_offset(pgd, va);
    if (p4d_none(*p4d) || p4d_bad(*p4d))
        return false;
    pud = pud_offset(p4d, va);
    if (pud_none(*pud) || pud_bad(*pud))
        return false;
    pmd = pmd_offset(pud, va);
    if (pmd_none(*pmd) || pmd_bad(*pmd) || pmd_trans_huge(*pmd))
        return false;
    ptep = pte_offset_kernel(pmd, va);
    if (pte_none(*ptep) || !pte_present(*ptep))
        return false;

    pg = pte_page(*ptep);
    if (!pg)
        return false;
    kaddr = page_address(pg);
    if (!kaddr)
        return false;
    if (write)
        return copy_from_user(kaddr + (va & ~PAGE_MASK), user_buf, len) == 0;
    return copy_to_user(user_buf, kaddr + (va & ~PAGE_MASK), len) == 0;
}

// 路径 2: phys → pfn → page → page_address (不经目标进程页表)
static bool gyro_chunk_via_kmap(phys_addr_t pa, void *user_buf, size_t len, bool write)
{
    struct page *pg;
    void *kaddr;

    if (!pfn_valid(__phys_to_pfn(pa)))
        return false;
    pg = pfn_to_page(__phys_to_pfn(pa));
    kaddr = page_address(pg);
    if (!kaddr)
        return false;
    if (write)
        return copy_from_user(kaddr + (pa & ~PAGE_MASK), user_buf, len) == 0;
    return copy_to_user(user_buf, kaddr + (pa & ~PAGE_MASK), len) == 0;
}

// 路径 3: vmap 单页映射 (独立虚拟窗口, 不依赖线性映射)
static bool gyro_chunk_via_vmap(phys_addr_t pa, void *user_buf, size_t len, bool write)
{
    struct page *pages[1];
    void *vaddr;
    bool ok;

    if (!pfn_valid(__phys_to_pfn(pa)))
        return false;
    pages[0] = pfn_to_page(__phys_to_pfn(pa));
    vaddr = vmap(pages, 1, VM_MAP, PAGE_KERNEL);
    if (!vaddr)
        return false;
    if (write)
        ok = copy_from_user(vaddr + (pa & ~PAGE_MASK), user_buf, len) == 0;
    else
        ok = copy_to_user(user_buf, vaddr + (pa & ~PAGE_MASK), len) == 0;
    vunmap(vaddr);
    return ok;
}

// 路径 4: ioremap_cache (兜底)
static bool gyro_chunk_via_ioremap(phys_addr_t pa, void *user_buf, size_t len, bool write)
{
    void *mapped = ioremap_cache(pa, len);
    bool ok = false;

    if (!mapped)
        return false;
    if (write)
        ok = copy_from_user(mapped, user_buf, len) == 0;
    else
        ok = copy_to_user(user_buf, mapped, len) == 0;
    iounmap(mapped);
    return ok;
}

// 选路入口: pte → kmap → vmap → ioremap
static bool gyro_chunk_rw(struct mm_struct *mm, uintptr_t va, phys_addr_t pa,
                          void *user_buf, size_t len, bool write)
{
    if (len > PAGE_SIZE)
        len = PAGE_SIZE;
    if (mm && gyro_chunk_via_pte(mm, va, user_buf, len, write))
        return true;
    if (gyro_chunk_via_kmap(pa, user_buf, len, write))
        return true;
    if (gyro_chunk_via_vmap(pa, user_buf, len, write))
        return true;
    return gyro_chunk_via_ioremap(pa, user_buf, len, write);
}

#endif // __GYRO_PHYSMEM_H__
