// SPDX-License-Identifier: GPL-2.0-only
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/bug.h>
#include <linux/mm.h>
#include <asm/nacre_registration.h>
#include <asm/sbi.h>

/* Resolve a missing mapping outside the hash locks without reading the word. */
int nacre_futex_fault_in(u32 __user *address)
{
	struct mm_struct *mm = current->mm;
	bool unlocked = false;
	int ret;

	mmap_read_lock(mm);
	ret = fixup_user_fault(mm, (unsigned long)address, 0, &unlocked);
	mmap_read_unlock(mm);
	return ret ? -EFAULT : 0;
}

/* Only locked native word comparisons cross M; the queue keys remain unchanged. */
int nacre_futex_compare(u32 __user *address, u32 expected)
{
    struct sbiret ret = sbi_ecall(NACRE_SBI_REGISTER_EXT, NACRE_FUTEX_COMPARE,
                                  task_pid_vnr(current), (unsigned long)address,
                                  expected, 0, 0, 0);
    BUG_ON(ret.error || (ret.value && ret.value != -EFAULT && ret.value != -EAGAIN));
    return ret.value;
}
