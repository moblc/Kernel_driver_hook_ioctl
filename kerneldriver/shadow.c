#include <linux/atomic.h>
#include <linux/errno.h>
#include <linux/kprobes.h>
#include <linux/list.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/pid.h>
#include <linux/ptrace.h>
#include <linux/sched/mm.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/wait.h>
#include <linux/version.h>

#include <asm/ptrace.h>
#include <asm/pgtable.h>

#include "shadow.h"

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0)
#define gyro_mmap_read_lock(mm) mmap_read_lock(mm)
#define gyro_mmap_read_unlock(mm) mmap_read_unlock(mm)
#else
#define gyro_mmap_read_lock(mm) down_read(&(mm)->mmap_sem)
#define gyro_mmap_read_unlock(mm) up_read(&(mm)->mmap_sem)
#endif

#define GYRO_PTE_UXN (1ULL << 54)
#define GYRO_SHADOW_CAP_PTE (1U << 0)
#define GYRO_SHADOW_CAP_FAULT_RECORD (1U << 1)

struct gyro_shadow_entry {
    struct list_head node;
    pid_t pid;
    unsigned long page;
    unsigned long pc;
    struct mm_struct *mm;
    pte_t original_pte;
    bool armed;
    atomic_t active_faults;
    wait_queue_head_t active_wait;
    __u32 reg_count;
    __u32 reg_index[GYRO_SHADOW_MAX_REGS];
    __u64 reg_value[GYRO_SHADOW_MAX_REGS];
    __u32 fp_reg_count;
    __u32 fp_reg_index[GYRO_SHADOW_MAX_REGS];
    __u64 fp_reg_value[GYRO_SHADOW_MAX_REGS];
    __u32 hit_count;
    unsigned long hit_pc[GYRO_SHADOW_MAX_HITS];
};

static LIST_HEAD(gyro_shadow_list);
static DEFINE_MUTEX(gyro_shadow_mutex);
static DEFINE_RAW_SPINLOCK(gyro_shadow_fault_lock);
static struct kprobe gyro_shadow_fault_probe;
static bool gyro_shadow_fault_probe_registered;

static struct gyro_shadow_entry *gyro_shadow_find_locked(pid_t pid,
                                                          unsigned long page,
                                                          struct mm_struct *mm)
{
    struct gyro_shadow_entry *entry;

    list_for_each_entry(entry, &gyro_shadow_list, node) {
        if (entry->pid == pid && entry->page == page &&
            (!mm || entry->mm == mm))
            return entry;
    }
    return NULL;
}

static int gyro_shadow_lookup_pte(struct mm_struct *mm, unsigned long addr,
                                  pte_t **ptep, spinlock_t **ptlp)
{
    pgd_t *pgd;
    p4d_t *p4d;
    pud_t *pud;
    pmd_t *pmd;

    pgd = pgd_offset(mm, addr);
    if (pgd_none(*pgd) || pgd_bad(*pgd))
        return -ENOENT;
    p4d = p4d_offset(pgd, addr);
    if (p4d_none(*p4d) || p4d_bad(*p4d))
        return -ENOENT;
    pud = pud_offset(p4d, addr);
    if (pud_none(*pud) || pud_bad(*pud))
        return -ENOENT;
    pmd = pmd_offset(pud, addr);
    if (pmd_none(*pmd) || pmd_bad(*pmd))
        return -EOPNOTSUPP;
#ifdef CONFIG_TRANSPARENT_HUGEPAGE
    if (pmd_trans_huge(*pmd))
        return -EOPNOTSUPP;
#endif
    *ptep = pte_offset_map_lock(mm, pmd, addr, ptlp);
    if (!*ptep)
        return -ENOENT;
    return 0;
}

static int gyro_shadow_set_uxn(struct mm_struct *mm, unsigned long addr,
                               pte_t value)
{
    pte_t *ptep;
    spinlock_t *ptl;
    int ret;

    ret = gyro_shadow_lookup_pte(mm, addr, &ptep, &ptl);
    if (ret)
        return ret;
    if (!pte_present(*ptep)) {
        pte_unmap_unlock(ptep, ptl);
        return -ENOENT;
    }
    /*
     * set_pte_at() adds the arm64 MTE tag synchronisation hook.  That helper
     * is intentionally not exported by Android GKI, so a loadable module
     * would fail modpost with an undefined mte_sync_tags reference.  The
     * caller already holds the PTE lock and flushes the mm TLB below; use the
     * architecture's low-level writer, which provides the required store
     * barrier without creating the non-exported module dependency.
     */
    set_pte(ptep, value);
    pte_unmap_unlock(ptep, ptl);
    flush_tlb_mm(mm);
    return 0;
}

static int gyro_shadow_get_pte(struct mm_struct *mm, unsigned long addr,
                               pte_t *value)
{
    pte_t *ptep;
    spinlock_t *ptl;
    int ret;

    ret = gyro_shadow_lookup_pte(mm, addr, &ptep, &ptl);
    if (ret)
        return ret;
    if (!pte_present(*ptep)) {
        pte_unmap_unlock(ptep, ptl);
        return -ENOENT;
    }
    *value = *ptep;
    pte_unmap_unlock(ptep, ptl);
    return 0;
}

static void gyro_shadow_apply_registers(struct gyro_shadow_entry *entry,
                                        struct pt_regs *regs)
{
    __u32 i;

    if (!regs)
        return;
    for (i = 0; i < entry->reg_count; ++i) {
        if (entry->reg_index[i] < ARRAY_SIZE(regs->regs))
            regs->regs[entry->reg_index[i]] = entry->reg_value[i];
    }
}

static int gyro_shadow_fault_pre(struct kprobe *probe, struct pt_regs *regs)
{
    struct gyro_shadow_entry *entry;
    unsigned long flags;
    unsigned long pc;
    bool apply = false;
    bool matched = false;

    (void)probe;
    if (!regs || !current->mm)
        return 0;
    pc = instruction_pointer(regs);
    raw_spin_lock_irqsave(&gyro_shadow_fault_lock, flags);
    list_for_each_entry(entry, &gyro_shadow_list, node) {
        if (entry->armed && entry->mm == current->mm &&
            pc >= entry->page && pc < entry->page + PAGE_SIZE) {
            if (entry->hit_count < GYRO_SHADOW_MAX_HITS)
                entry->hit_pc[entry->hit_count++] = pc;
            atomic_inc(&entry->active_faults);
            apply = pc == entry->pc;
            matched = true;
            break;
        }
    }
    raw_spin_unlock_irqrestore(&gyro_shadow_fault_lock, flags);

    /* Do not touch the wait queue while holding the raw fault lock.  The
     * active counter keeps the entry alive while the register update runs. */
    if (matched) {
        if (apply)
            gyro_shadow_apply_registers(entry, regs);
        if (atomic_dec_and_test(&entry->active_faults))
            wake_up_all(&entry->active_wait);
    }
    return 0;
}

static void gyro_shadow_wait_faults(struct gyro_shadow_entry *entry)
{
    wait_event(entry->active_wait, atomic_read(&entry->active_faults) == 0);
}

int gyro_shadow_enable(bool install_fault_probe)
{
    int ret;

    if (!install_fault_probe)
        return 0;
    mutex_lock(&gyro_shadow_mutex);
    if (gyro_shadow_fault_probe_registered) {
        mutex_unlock(&gyro_shadow_mutex);
        return 0;
    }
    memset(&gyro_shadow_fault_probe, 0, sizeof(gyro_shadow_fault_probe));
    gyro_shadow_fault_probe.symbol_name = "do_mem_abort";
    gyro_shadow_fault_probe.pre_handler = gyro_shadow_fault_pre;
    ret = register_kprobe(&gyro_shadow_fault_probe);
    if (!ret) {
        gyro_shadow_fault_probe_registered = true;
    }
    mutex_unlock(&gyro_shadow_mutex);
    return ret;
}

void gyro_shadow_disable(void)
{
    struct gyro_shadow_entry *entry;
    struct gyro_shadow_entry *tmp;

    mutex_lock(&gyro_shadow_mutex);
    if (gyro_shadow_fault_probe_registered) {
        unregister_kprobe(&gyro_shadow_fault_probe);
        gyro_shadow_fault_probe_registered = false;
    }
    raw_spin_lock_irq(&gyro_shadow_fault_lock);
    list_for_each_entry_safe(entry, tmp, &gyro_shadow_list, node) {
        list_del(&entry->node);
        raw_spin_unlock_irq(&gyro_shadow_fault_lock);
        gyro_shadow_wait_faults(entry);
        if (entry->mm) {
            gyro_mmap_read_lock(entry->mm);
            gyro_shadow_set_uxn(entry->mm, entry->page, entry->original_pte);
            gyro_mmap_read_unlock(entry->mm);
            mmput(entry->mm);
        }
        kfree(entry);
        raw_spin_lock_irq(&gyro_shadow_fault_lock);
    }
    raw_spin_unlock_irq(&gyro_shadow_fault_lock);
    mutex_unlock(&gyro_shadow_mutex);
}

int gyro_shadow_add(const struct gyro_shadow_request *request)
{
    struct task_struct *task;
    struct mm_struct *mm;
    struct vm_area_struct *vma;
    struct gyro_shadow_entry *entry;
    pte_t original;
    unsigned long page;
    int ret;

    /* Without the optional fault hook, setting UXN would only turn a normal
     * instruction fetch into SIGSEGV.  Refuse the request instead of leaving
     * the target page in a broken state. */
    mutex_lock(&gyro_shadow_mutex);
    if (!gyro_shadow_fault_probe_registered) {
        mutex_unlock(&gyro_shadow_mutex);
        return -EOPNOTSUPP;
    }
    if (!request || request->pid < 1 || !request->addr)
        goto invalid_request;
    if (request->reg_count > GYRO_SHADOW_MAX_REGS ||
        request->fp_reg_count > GYRO_SHADOW_MAX_REGS)
        goto invalid_request;

    task = get_pid_task(find_vpid(request->pid), PIDTYPE_PID);
    if (!task)
        goto no_task;
    mm = get_task_mm(task);
    put_task_struct(task);
    if (!mm)
        goto no_mm;
    page = request->addr & PAGE_MASK;

    gyro_mmap_read_lock(mm);
    vma = find_vma(mm, page);
    if (!vma || page < vma->vm_start || !(vma->vm_flags & VM_EXEC)) {
        gyro_mmap_read_unlock(mm);
        mmput(mm);
        ret = -EFAULT;
        goto out_unlock;
    }
    ret = gyro_shadow_get_pte(mm, page, &original);
    if (!ret)
        ret = gyro_shadow_set_uxn(mm, page, __pte(pte_val(original) |
                                                   GYRO_PTE_UXN));
    gyro_mmap_read_unlock(mm);
    if (ret) {
        mmput(mm);
        goto out_unlock;
    }

    raw_spin_lock_irq(&gyro_shadow_fault_lock);
    entry = gyro_shadow_find_locked(request->pid, page, mm);
    if (entry) {
        entry->pc = request->addr & ~3UL;
        entry->reg_count = request->reg_count;
        memcpy(entry->reg_index, request->reg_index,
               sizeof(entry->reg_index));
        memcpy(entry->reg_value, request->reg_value,
               sizeof(entry->reg_value));
        entry->fp_reg_count = request->fp_reg_count;
        memcpy(entry->fp_reg_index, request->fp_reg_index,
               sizeof(entry->fp_reg_index));
        memcpy(entry->fp_reg_value, request->fp_reg_value,
               sizeof(entry->fp_reg_value));
        entry->hit_count = 0;
        entry->armed = true;
        raw_spin_unlock_irq(&gyro_shadow_fault_lock);
        mmput(mm);
        mutex_unlock(&gyro_shadow_mutex);
        return 0;
    }
    raw_spin_unlock_irq(&gyro_shadow_fault_lock);

    entry = kzalloc(sizeof(*entry), GFP_KERNEL);
    if (!entry) {
        /* The PTE was armed before the software entry was allocated.  Restore
         * it before releasing the serialization lock so a failed request does
         * not leave an executable page permanently disabled. */
        gyro_mmap_read_lock(mm);
        gyro_shadow_set_uxn(mm, page, original);
        gyro_mmap_read_unlock(mm);
        mmput(mm);
        ret = -ENOMEM;
        goto out_unlock;
    }
    INIT_LIST_HEAD(&entry->node);
    init_waitqueue_head(&entry->active_wait);
    atomic_set(&entry->active_faults, 0);
    entry->pid = request->pid;
    entry->page = page;
    entry->pc = request->addr & ~3UL;
    entry->mm = mm;
    entry->original_pte = original;
    entry->armed = true;
    entry->reg_count = request->reg_count;
    memcpy(entry->reg_index, request->reg_index, sizeof(entry->reg_index));
    memcpy(entry->reg_value, request->reg_value, sizeof(entry->reg_value));
    entry->fp_reg_count = request->fp_reg_count;
    memcpy(entry->fp_reg_index, request->fp_reg_index,
           sizeof(entry->fp_reg_index));
    memcpy(entry->fp_reg_value, request->fp_reg_value,
           sizeof(entry->fp_reg_value));
    raw_spin_lock_irq(&gyro_shadow_fault_lock);
    list_add_tail(&entry->node, &gyro_shadow_list);
    raw_spin_unlock_irq(&gyro_shadow_fault_lock);
    mutex_unlock(&gyro_shadow_mutex);
    return 0;

no_task:
    ret = -ESRCH;
    goto out_unlock;
no_mm:
    ret = -EINVAL;
    goto out_unlock;
invalid_request:
    ret = -EINVAL;
out_unlock:
    mutex_unlock(&gyro_shadow_mutex);
    return ret;
}

int gyro_shadow_del(__s32 pid, __u64 addr)
{
    struct gyro_shadow_entry *entry;
    unsigned long page = (unsigned long)addr & PAGE_MASK;

    mutex_lock(&gyro_shadow_mutex);
    raw_spin_lock_irq(&gyro_shadow_fault_lock);
    entry = gyro_shadow_find_locked(pid, page, NULL);
    if (!entry) {
        raw_spin_unlock_irq(&gyro_shadow_fault_lock);
        mutex_unlock(&gyro_shadow_mutex);
        return -ENOENT;
    }
    list_del(&entry->node);
    raw_spin_unlock_irq(&gyro_shadow_fault_lock);
    gyro_shadow_wait_faults(entry);
    if (entry->mm) {
        gyro_mmap_read_lock(entry->mm);
        gyro_shadow_set_uxn(entry->mm, entry->page, entry->original_pte);
        gyro_mmap_read_unlock(entry->mm);
        mmput(entry->mm);
    }
    kfree(entry);
    mutex_unlock(&gyro_shadow_mutex);
    return 0;
}

int gyro_shadow_get_hits(struct gyro_shadow_request *request)
{
    struct gyro_shadow_entry *entry;
    unsigned long page;
    __u32 i;

    if (!request || request->pid < 1 || !request->addr)
        return -EINVAL;
    page = (unsigned long)request->addr & PAGE_MASK;
    mutex_lock(&gyro_shadow_mutex);
    raw_spin_lock_irq(&gyro_shadow_fault_lock);
    entry = gyro_shadow_find_locked(request->pid, page, NULL);
    if (!entry) {
        raw_spin_unlock_irq(&gyro_shadow_fault_lock);
        mutex_unlock(&gyro_shadow_mutex);
        return -ENOENT;
    }
    request->hit_count = entry->hit_count;
    for (i = 0; i < entry->hit_count && i < GYRO_SHADOW_MAX_HITS; ++i)
        request->hit_pc[i] = entry->hit_pc[i];
    entry->hit_count = 0;
    raw_spin_unlock_irq(&gyro_shadow_fault_lock);
    mutex_unlock(&gyro_shadow_mutex);
    return 0;
}

__u32 gyro_shadow_capabilities(void)
{
    if (!gyro_shadow_fault_probe_registered)
        return 0;
    return GYRO_SHADOW_CAP_PTE | GYRO_SHADOW_CAP_FAULT_RECORD;
}
