// ============================================================================
// gyro_physmem.h —— 多路径物理读 (chunk read, 参考 paradise_gyro 方案)
//
// 背景: 单一 ioremap_cache 路径在某些场景会失效或被监测:
//   · 高内存(ZONE_HIGHMEM)页 ioremap 失败
//   · ioremap 行为被监控(设备节点/页缓存指纹)
//   · 某些页类型(PFN 不连续/脏页/只读) ioremap 报错
// 多路径方案: 按"最合适 → 最重"的顺序尝试, 每次只处理单页(4KB/16KB),
// 页内循环. 提高成功率和隐蔽性.
//
// 路径优先级 (gyro 选路逻辑):
//   1. chunk_read_pte     —— 直接写目标进程 pte 所指物理页 (最快, 无映射)
//   2. chunk_read_kmap    —— kmap_local_page + copy (标准内核方法, 稳)
//   3. chunk_read_vmap    —— vmap 批量映射 (连续多页时用)
//   4. chunk_read_ioremap —— ioremap_cache (兜底, 兼容老路径)
//
// 全部 gyro_* 伪装命名; 与 entry.c 的 gyro_read_mem/gyro_write_mem 对接.
// ============================================================================
#ifndef __GYRO_PHYSMEM_H__
#define __GYRO_PHYSMEM_H__

#include <linux/mm.h>
#include <linux/highmem.h>
#include <linux/io.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#include <asm/pgtable.h>

// ---------------------------------------------------------------------------
// 路径 1: pte 直读/直写 —— 通过目标进程页表直接操作物理页
//   最快、无 ioremap 痕迹; 需要目标进程 mm 引用.
// ---------------------------------------------------------------------------
static bool gyro_chunk_via_pte(struct mm_struct *mm, uintptr_t va,
                               void *kbuf, size_t len, bool write)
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

    kaddr = kmap_local_page(pg);
    if (!kaddr)
        return false;
    if (write)
        memcpy(kaddr + (va & ~PAGE_MASK), kbuf, len);
    else
        memcpy(kbuf, kaddr + (va & ~PAGE_MASK), len);
    kunmap_local(kaddr);
    return true;
}

// ---------------------------------------------------------------------------
// 路径 2: kmap_local_page (通过 struct page, 标准内核读法)
// ---------------------------------------------------------------------------
static bool gyro_chunk_via_kmap(phys_addr_t pa, void *kbuf, size_t len, bool write)
{
    struct page *pg = pfn_to_page(__phys_to_pfn(pa));
    void *kaddr;

    if (!pg || PageHighMem(pg))
        return false;
    kaddr = kmap_local_page(pg);
    if (!kaddr)
        return false;
    if (write)
        memcpy(kaddr + (pa & ~PAGE_MASK), kbuf, len);
    else
        memcpy(kbuf, kaddr + (pa & ~PAGE_MASK), len);
    kunmap_local(kaddr);
    return true;
}

// ---------------------------------------------------------------------------
// 路径 3: vmap (批量页映射, 这里单页也走 vmap 简化逻辑)
// ---------------------------------------------------------------------------
static bool gyro_chunk_via_vmap(phys_addr_t pa, void *kbuf, size_t len, bool write)
{
    struct page *pg = pfn_to_page(__phys_to_pfn(pa));
    struct page *pages[1] = { pg };
    void *vaddr;

    if (!pg)
        return false;
    vaddr = vmap(pages, 1, VM_MAP, PAGE_KERNEL);
    if (!vaddr)
        return false;
    if (write)
        memcpy(vaddr + (pa & ~PAGE_MASK), kbuf, len);
    else
        memcpy(kbuf, vaddr + (pa & ~PAGE_MASK), len);
    vunmap(vaddr);
    return true;
}

// ---------------------------------------------------------------------------
// 路径 4: ioremap_cache (兜底, 原 memory.h 的 gyro_pa_read/write)
// ---------------------------------------------------------------------------
static bool gyro_chunk_via_ioremap(phys_addr_t pa, void *kbuf, size_t len, bool write)
{
    void *mapped = ioremap_cache(pa, len);
    bool ok = false;

    if (!mapped)
        return false;
    if (write) {
        if (copy_from_user(mapped, kbuf, len) == 0)
            ok = true;
    } else {
        if (copy_to_user(kbuf, mapped, len) == 0)
            ok = true;
    }
    iounmap(mapped);
    return ok;
}

// ---------------------------------------------------------------------------
// 选路入口: 单页内读写, 按优先级尝试各路径
//   返回 true = 成功. pte 路径需要 mm, 由上层传入 (可为 NULL 跳过).
// ---------------------------------------------------------------------------
static bool gyro_chunk_rw(struct mm_struct *mm, uintptr_t va,
                          phys_addr_t pa, void *user_buf,
                          size_t len, bool write)
{
    size_t page_off = va & ~PAGE_MASK;
    uint8_t staging[PAGE_SIZE];     // 单页暂存, 统一处理 partial copy

    if (len > PAGE_SIZE)
        len = PAGE_SIZE;

    // --- 路径 1: pte 直读 ---
    if (mm) {
        if (gyro_chunk_via_pte(mm, va, staging, len, write))
            goto done_user;
    }

    // --- 路径 2: kmap ---
    if (gyro_chunk_via_kmap(pa, staging, len, write))
        goto done_user;

    // --- 路径 3: vmap ---
    if (gyro_chunk_via_vmap(pa, staging, len, write))
        goto done_user;

    // --- 路径 4: ioremap (内部直接 copy_to/from_user, 特殊处理) ---
    {
        void *mapped = ioremap_cache(pa, len);
        if (mapped) {
            bool ok = false;
            if (write)
                ok = (copy_from_user(mapped, user_buf, len) == 0);
            else
                ok = (copy_to_user(user_buf, mapped, len) == 0);
            iounmap(mapped);
            return ok;
        }
    }
    return false;

done_user:
    // staging 与 user_buf 交换
    if (write)
        memcpy(staging, user_buf, len);
    else
        memcpy(user_buf, staging, len);
    return true;
}

#endif // __GYRO_PHYSMEM_H__
