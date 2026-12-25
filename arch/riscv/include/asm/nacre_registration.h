/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _ASM_RISCV_NACRE_REGISTRATION_H
#define _ASM_RISCV_NACRE_REGISTRATION_H

/* Explicit private access FIDs in the NACRE extension. */
#define NACRE_UACCESS_SCOPE_BEGIN 0x19
#define NACRE_UACCESS_PRIVATE_GET_USER_READ 0x1a
#define NACRE_UACCESS_SCOPE_END 0x1b
#define NACRE_UACCESS_PRIVATE_COPY_TO_USER 0x1c
#define NACRE_UACCESS_PRIVATE_PUT_USER_WRITE 0x1d
#define NACRE_UACCESS_PRIVATE_COPY_FROM_USER 0x1e
#define NACRE_UACCESS_PRIVATE_CLEAR_USER 0x1f
#define NACRE_UACCESS_PRIVATE_COPY_KERNEL_ALIAS 0x24

#define NACRE_SBI_REGISTER_EXT 0x084e4143
#define NACRE_SW_SET_LINUX_GATE 0x60
#define NACRE_SW_ENTER_ENCLAVE 0x61
/* No input arguments; returns the fixed Agent ingress in sbiret.value. */
#define NACRE_SBI_PREPARE 0
#define NACRE_SERVICE_RELEASE 22
#define NACRE_CSR_ASSTATUS 0x7c2
#define NACRE_ASSTATUS_SPA 2
#define NACRE_AS_ECALL 24
#define NACRE_ENTER_UNREGISTER 2
#define NACRE_ENTER_FORK 3
#define NACRE_FORK_CHILD 4
/* Shared-mm clone with optional libc parent-TID/clear-child-TID notification. */
#define NACRE_THREAD_FLAGS 0x000d0f00UL
#define NACRE_PTHREAD_FLAGS 0x003d0f00UL
#define NACRE_THREAD_ADMIT 0x44
#define NACRE_THREAD_SEAL 0x45
#define NACRE_THREAD_ABORT 0x5a
#define NACRE_TASK_DETACH 0x46
#define NACRE_FUTEX_COMPARE 0x47
#define NACRE_CONTAINER_ADMIT 0x52
#define NACRE_GRANT_SAVE 0x53
#define NACRE_GRANT_RESTORE 0x54
#define NACRE_M_GATE_SWITCH 0x55
#define NACRE_SERVICE_GRANT_BIT 0x100

#define NACRE_IDLE 0
#define NACRE_REQUESTED 1
#define NACRE_PREPARED 2
#define NACRE_HANDOFF 3

#ifndef __ASSEMBLY__
#include <linux/types.h>
void nacre_gate_entry(void);
void nacre_grant_switch(unsigned long fid);
struct pt_regs;
int nacre_futex_fault_in(u32 __user *address);
int nacre_futex_compare(u32 __user *address, u32 expected);
struct vm_area_struct;
bool nacre_buffer_vma(const struct vm_area_struct *vma);
unsigned long nacre_buffer_capacity(const struct vm_area_struct *vma);
long nacre_buffer_grow(unsigned long capacity);
int nacre_buffer_prepare(unsigned long *address, unsigned long *capacity);
int nacre_bind_initial(unsigned long buffer, unsigned long capacity);
struct mm_struct;
struct task_struct;
struct ksignal;
bool nacre_signal_dispatch(struct pt_regs *regs);
void nacre_signal_restart(struct pt_regs *regs);
long nacre_signal_control(unsigned long operation, unsigned long buffer,
                          unsigned long stack, struct pt_regs *regs);

void nacre_signal_release(void);
int nacre_fork_mm_prepare(struct mm_struct *mm);
void nacre_fork_publish(struct task_struct *child);
struct vm_area_struct *nacre_buffer_thread_prepare(void);
int nacre_buffer_thread_admit(struct vm_area_struct *vma, pid_t tid);
void nacre_buffer_thread_abort(struct vm_area_struct *vma);
void nacre_buffer_release(void);
void nacre_buffer_release_locked(void);
void nacre_activate(void);
void nacre_fork_child_return(void);
void nacre_fork_asm(unsigned long cid, unsigned long pid, struct pt_regs *regs);
int nacre_buffer_fork_prepare(struct mm_struct *mm, unsigned long *address, unsigned long *capacity);
struct linux_binprm;
bool nacre_agent_vma(const struct vm_area_struct *vma);
unsigned long nacre_app_vm_pages(struct mm_struct *mm);
int nacre_exec_reserve(struct mm_struct *mm);
int nacre_exec_prepare(struct linux_binprm *bprm);
void __noreturn nacre_exec_handoff(void);
void nacre_exec_cancel(void);
void nacre_exec_commit(void);
void nacre_exec_mmput(struct mm_struct *mm);
void nacre_exit(void);
void nacre_unregister_asm(unsigned long cid, unsigned long pid, struct pt_regs *regs);
long nacre_gate_fd_precheck(struct pt_regs *regs, unsigned long syscall);
void nacre_user_return_prepare(struct pt_regs *regs);
#endif
#endif
