#include <linux/sched/signal.h>
#include <linux/types.h>
#include <linux/sched.h>
#include <linux/module.h>
#include <linux/tty.h>
#include <linux/mm.h>
#include <linux/string.h>
#include <linux/version.h>
#include <linux/sched.h>
#include <linux/pid.h>
#include <linux/errno.h>
#if(LINUX_VERSION_CODE >= KERNEL_VERSION(4,14,83))
#include <linux/sched/mm.h>
#endif
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0)
#define gyro_process_mmap_lock(mm) mmap_read_lock(mm)
#define gyro_process_mmap_unlock(mm) mmap_read_unlock(mm)
#else
#define gyro_process_mmap_lock(mm) down_read(&(mm)->mmap_sem)
#define gyro_process_mmap_unlock(mm) up_read(&(mm)->mmap_sem)
#endif
#define ARC_PATH_MAX 256

#include <linux/fs.h>    // For file and d_path
#include <linux/path.h>  // For struct path
#include <linux/dcache.h>// For d_path
#ifndef ARC_PATH_MAX
#define ARC_PATH_MAX PATH_MAX
#endif
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
uintptr_t gyro_module_base(pid_t pid, const char *name)
{
	struct task_struct* task;
	struct mm_struct* mm;
	struct vm_area_struct *vma;
	size_t count = 0;
	char buf[ARC_PATH_MAX];
	char *path_nm = NULL;

	task = get_pid_task(find_vpid(pid), PIDTYPE_PID);
	if (!task) {
		return 0;
	}

	mm = get_task_mm(task);
	put_task_struct(task);
	if (!mm) {
		return 0;
	}
	gyro_process_mmap_lock(mm);
	vma = find_vma(mm, 0);
	while (vma) {
		if (vma->vm_file) {
			path_nm = d_path(&vma->vm_file->f_path, buf, ARC_PATH_MAX-1);
			if (!IS_ERR(path_nm) && !strcmp(kbasename(path_nm), name)) {
				count = (uintptr_t)vma->vm_start;
				break;
			}
		}
		if (vma->vm_end >= (unsigned long)-1) break; // Prevent wrapping around
		vma = find_vma(mm, vma->vm_end);
	}
	gyro_process_mmap_unlock(mm);
	mmput(mm);
	return count;
}
#else
uintptr_t gyro_module_base(pid_t pid, const char *name)
{
    struct task_struct *task;
    struct mm_struct *mm;
    struct vm_area_struct *vma;
    size_t count = 0;
    char buf[ARC_PATH_MAX];
    char *path_nm = "";
    task = get_pid_task(find_vpid(pid), PIDTYPE_PID);
    if (!task) {
        return 0;
    }

    mm = get_task_mm(task);
    put_task_struct(task);
    if (!mm) {
        return 0;
    }
	gyro_process_mmap_lock(mm);
    for (vma = mm->mmap; vma; vma = vma->vm_next) {
            struct file *file = vma->vm_file;
            if (file) {
				path_nm = d_path(&file->f_path, buf, ARC_PATH_MAX-1);
				if (!IS_ERR(path_nm) && !strcmp(kbasename(path_nm), name)) {
                    count = vma->vm_start;
                    break;
                }
            }
    }
	gyro_process_mmap_unlock(mm);

    mmput(mm);
    return count;
}
#endif

pid_t gyro_find_pid(char *comm)
{
	struct task_struct *task;
	for_each_process(task) {
		if (strncmp(task->comm, comm, TASK_COMM_LEN) == 0) {
			return task->pid;
		}
	}
	return 0;
}
