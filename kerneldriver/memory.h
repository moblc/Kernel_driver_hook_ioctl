#include <linux/sched.h>
#include <linux/tty.h>
#include <linux/io.h>
#include <linux/mm.h>
#include <linux/highmem.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>
#include <linux/version.h>
#if(LINUX_VERSION_CODE >= KERNEL_VERSION(4,14,83))
#include <linux/sched/mm.h>
#endif
#include <asm/cpu.h>
#include <asm/io.h>
#include <asm/page.h>
#include <asm/pgtable.h>

extern int gyro_memory_mode;

enum gyro_memory_mode {
	GYRO_MEMORY_LINEAR = 0,
	GYRO_MEMORY_KMAP = 1,
	GYRO_MEMORY_VMAP = 2,
	GYRO_MEMORY_IOREMAP = 3,
	GYRO_MEMORY_PTE = 4,
};

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0)
#define gyro_mm_read_lock(mm) mmap_read_lock(mm)
#define gyro_mm_read_unlock(mm) mmap_read_unlock(mm)
#else
#define gyro_mm_read_lock(mm) down_read(&(mm)->mmap_sem)
#define gyro_mm_read_unlock(mm) up_read(&(mm)->mmap_sem)
#endif

// ============================================================================
// 物理地址翻译 + ioremap 读写 (多页循环), 全部 gyro_* 伪装命名
// 与 paradise_gyro 方案同思路: 纯页表遍历, 不使用会睡眠的 mmap_lock 接口
// ============================================================================

/*
 * The Android 5.4/5.10/5.15 arm64 trees all expose the folded p4d helpers.
 * Using the same walk for all three targets avoids a version split that does
 * not actually track the page-table configuration.
 */
static phys_addr_t gyro_walk_pa(struct mm_struct *mm, uintptr_t va)
{
	pgd_t *pgd;
	p4d_t *p4d;
	pud_t *pud;
	pmd_t *pmd;
	pte_t *ptep;
	spinlock_t *ptl;
	phys_addr_t page_addr;

	pgd = pgd_offset(mm, va);
	if (pgd_none(*pgd) || pgd_bad(*pgd))
		return 0;
	p4d = p4d_offset(pgd, va);
	if (p4d_none(*p4d) || p4d_bad(*p4d))
		return 0;
	pud = pud_offset(p4d, va);
	if (pud_none(*pud) || pud_bad(*pud))
		return 0;
	pmd = pmd_offset(pud, va);
	if (pmd_none(*pmd) || pmd_bad(*pmd))
		return 0;
#ifdef CONFIG_TRANSPARENT_HUGEPAGE
	if (pmd_trans_huge(*pmd))
		return 0;
#endif

	ptep = pte_offset_map_lock(mm, pmd, va, &ptl);
	if (!ptep)
		return 0;
	if (pte_none(*ptep) || !pte_present(*ptep)) {
		pte_unmap_unlock(ptep, ptl);
		return 0;
	}
	page_addr = (phys_addr_t)pte_pfn(*ptep) << PAGE_SHIFT;
	pte_unmap_unlock(ptep, ptl);
	return page_addr + offset_in_page(va);
}

/* Requests are page-split before reaching these helpers.  Check both the
 * physical-address arithmetic and the PFN at the end of the requested span.
 * This is more reliable than deriving a byte limit from si_meminfo(), which
 * reports pages and can overflow when converted on arm64.
 */
static bool gyro_valid_phys(phys_addr_t addr, size_t count)
{
	phys_addr_t last;

	if (!count || addr > (phys_addr_t)-1 - (count - 1))
		return false;
	last = addr + count - 1;
	return pfn_valid(__phys_to_pfn(addr)) &&
	       pfn_valid(__phys_to_pfn(last));
}

static size_t gyro_pa_read_linear(phys_addr_t pa, void *buffer, size_t size)
{
	void *mapped;

	if (!gyro_valid_phys(pa, size))
		return 0;
	mapped = phys_to_virt(pa);
	if (copy_to_user(buffer, mapped, size))
		return 0;
	return size;
}

static size_t gyro_pa_read_kmap(phys_addr_t pa, void *buffer, size_t size)
{
	struct page *page;
	void *mapped;

	if (!gyro_valid_phys(pa, size))
		return 0;
	page = pfn_to_page(__phys_to_pfn(pa));
	mapped = kmap(page);
	if (!mapped)
		return 0;
	if (copy_to_user(buffer, (char *)mapped + offset_in_page(pa), size)) {
		kunmap(page);
		return 0;
	}
	kunmap(page);
	return size;
}

static size_t gyro_pa_read_vmap(phys_addr_t pa, void *buffer, size_t size)
{
	struct page *page;
	void *mapped;

	if (!gyro_valid_phys(pa, size))
		return 0;
	page = pfn_to_page(__phys_to_pfn(pa));
	mapped = vmap(&page, 1, VM_MAP, PAGE_KERNEL);
	if (!mapped)
		return 0;
	if (copy_to_user(buffer, (char *)mapped + offset_in_page(pa), size)) {
		vunmap(mapped);
		return 0;
	}
	vunmap(mapped);
	return size;
}

static size_t gyro_pa_read_ioremap(phys_addr_t pa, void *buffer, size_t size)
{
	void* mapped;

	if (!gyro_valid_phys(pa, size)) {
		return 0;
	}
	mapped = ioremap_cache(pa, size);
	if (!mapped) {
		return 0;
	}
	if(copy_to_user(buffer, mapped, size)) {
		iounmap(mapped);
		return 0;
	}
	iounmap(mapped);
	return size;
}

static size_t gyro_pa_read(phys_addr_t pa, void *buffer, size_t size)
{
	switch (gyro_memory_mode) {
	case GYRO_MEMORY_LINEAR:
		return gyro_pa_read_linear(pa, buffer, size);
	case GYRO_MEMORY_KMAP:
		return gyro_pa_read_kmap(pa, buffer, size);
	case GYRO_MEMORY_VMAP:
		return gyro_pa_read_vmap(pa, buffer, size);
	case GYRO_MEMORY_PTE:
		/* The PTE path intentionally falls back to a checked mapping. */
		return gyro_pa_read_ioremap(pa, buffer, size);
	case GYRO_MEMORY_IOREMAP:
	default:
		return gyro_pa_read_ioremap(pa, buffer, size);
	}
}

static size_t gyro_pa_write_linear(phys_addr_t pa, void *buffer, size_t size)
{
	void *mapped;

	if (!gyro_valid_phys(pa, size))
		return 0;
	mapped = phys_to_virt(pa);
	if (copy_from_user(mapped, buffer, size))
		return 0;
	return size;
}

static size_t gyro_pa_write_kmap(phys_addr_t pa, void *buffer, size_t size)
{
	struct page *page;
	void *mapped;

	if (!gyro_valid_phys(pa, size))
		return 0;
	page = pfn_to_page(__phys_to_pfn(pa));
	mapped = kmap(page);
	if (!mapped)
		return 0;
	if (copy_from_user((char *)mapped + offset_in_page(pa), buffer, size)) {
		kunmap(page);
		return 0;
	}
	kunmap(page);
	return size;
}

static size_t gyro_pa_write_vmap(phys_addr_t pa, void *buffer, size_t size)
{
	struct page *page;
	void *mapped;

	if (!gyro_valid_phys(pa, size))
		return 0;
	page = pfn_to_page(__phys_to_pfn(pa));
	mapped = vmap(&page, 1, VM_MAP, PAGE_KERNEL);
	if (!mapped)
		return 0;
	if (copy_from_user((char *)mapped + offset_in_page(pa), buffer, size)) {
		vunmap(mapped);
		return 0;
	}
	vunmap(mapped);
	return size;
}

static size_t gyro_pa_write_ioremap(phys_addr_t pa, void *buffer, size_t size)
{
	void* mapped;

	if (!gyro_valid_phys(pa, size)) {
		return 0;
	}
	mapped = ioremap_cache(pa, size);
	if (!mapped) {
		return 0;
	}
	if(copy_from_user(mapped, buffer, size)) {
		iounmap(mapped);
		return 0;
	}
	iounmap(mapped);
	return size;
}

static size_t gyro_pa_write(phys_addr_t pa, void *buffer, size_t size)
{
	switch (gyro_memory_mode) {
	case GYRO_MEMORY_LINEAR:
		return gyro_pa_write_linear(pa, buffer, size);
	case GYRO_MEMORY_KMAP:
		return gyro_pa_write_kmap(pa, buffer, size);
	case GYRO_MEMORY_VMAP:
		return gyro_pa_write_vmap(pa, buffer, size);
	case GYRO_MEMORY_PTE:
		return gyro_pa_write_ioremap(pa, buffer, size);
	case GYRO_MEMORY_IOREMAP:
	default:
		return gyro_pa_write_ioremap(pa, buffer, size);
	}
}

bool gyro_read_mem(pid_t pid, uintptr_t addr, void* buffer, size_t size)
{
	struct task_struct* task;
	struct mm_struct* mm;
	phys_addr_t pa;
	size_t max;
	bool ok = true;

	task = get_pid_task(find_vpid(pid), PIDTYPE_PID);
	if (!task) {
		return false;
	}
	mm = get_task_mm(task);
	put_task_struct(task);
	if (!mm) {
		return false;
	}
	gyro_mm_read_lock(mm);
	while (size > 0) {
		pa = gyro_walk_pa(mm, addr);
		max = min(PAGE_SIZE - (addr & (PAGE_SIZE - 1)), min(size, PAGE_SIZE));
		if (!pa || gyro_pa_read(pa, buffer, max) != max) {
			ok = false;
			break;
		}
		size -= max;
		buffer += max;
		addr += max;
	}
	gyro_mm_read_unlock(mm);
	mmput(mm);
	return ok && size == 0;
}

bool gyro_write_mem(pid_t pid, uintptr_t addr, void* buffer, size_t size)
{
	struct task_struct* task;
	struct mm_struct* mm;
	phys_addr_t pa;
	size_t max;
	bool ok = true;

	task = get_pid_task(find_vpid(pid), PIDTYPE_PID);
	if (!task) {
		return false;
	}
	mm = get_task_mm(task);
	put_task_struct(task);
	if (!mm) {
		return false;
	}
	gyro_mm_read_lock(mm);
	while (size > 0) {
		pa = gyro_walk_pa(mm, addr);
		max = min(PAGE_SIZE - (addr & (PAGE_SIZE - 1)), min(size, PAGE_SIZE));
		if (!pa || gyro_pa_write(pa, buffer, max) != max) {
			ok = false;
			break;
		}
		size -= max;
		buffer += max;
		addr += max;
	}
	gyro_mm_read_unlock(mm);
	mmput(mm);
	return ok && size == 0;
}
