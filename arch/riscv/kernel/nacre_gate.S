/* SPDX-License-Identifier: GPL-2.0-only */
#include <linux/linkage.h>
#include <asm/asm.h>
#include <asm/asm-offsets.h>
#include <asm/csr.h>
#include <asm/nacre_registration.h>
#include <asm/scs.h>
#include <asm/thread_info.h>

	.section .noinstr.text, "ax"
SYM_CODE_START(nacre_gate_entry)
	/* U is already at task_pt_regs(); R lives immediately below it. */
	csrr tp, CSR_SCRATCH
	REG_S sp, TASK_TI_KERNEL_SP(tp)
#ifdef CONFIG_VMAP_STACK
	addi sp, sp, -PT_SIZE_ON_STACK
	srli sp, sp, THREAD_SHIFT
	andi sp, sp, 1
	bnez sp, .Lnacre_bad_stack
	REG_L sp, TASK_TI_KERNEL_SP(tp)
#endif
	addi sp, sp, -PT_SIZE_ON_STACK
	/* Only dispatch scalars and the fixed AS return selectors are live. */
	REG_S a0, PT_A0(sp)
	REG_S a1, PT_A1(sp)
	REG_S a2, PT_A2(sp)
	REG_S a7, PT_A7(sp)
	REG_S s0, PT_S0(sp)
	REG_S s1, PT_S1(sp)
	REG_S s2, PT_S2(sp)
	REG_S s3, PT_S3(sp)
	REG_S s4, PT_S4(sp)
	REG_S s5, PT_S5(sp)
	addi t0, sp, PT_SIZE_ON_STACK
	REG_S t0, PT_SP(sp)
	li t0, SR_SUM | SR_FS_VS
	csrrc t1, CSR_STATUS, t0
	REG_S t1, PT_STATUS(sp)
	csrr t0, CSR_EPC
	REG_S t0, PT_EPC(sp)
	csrr t0, CSR_CAUSE
	REG_S t0, PT_CAUSE(sp)
	csrw CSR_SCRATCH, zero
	/* Scheduling may return directly to an ordinary task without another trap. */
	li t0, NACRE_ASSTATUS_SPA
#ifndef CONFIG_NACRE_SW_BASELINE
	csrc NACRE_CSR_ASSTATUS, t0
#endif
	load_global_pointer
	scs_load_current
	/* R retains CID/PID/U even when the handler schedules another task. */
	call nacre_gate_dispatch
	j nacre_gate_return
#ifdef CONFIG_VMAP_STACK
.Lnacre_bad_stack:
	/* Switch before storing anything to the exhausted task stack. */
	csrrw x31, CSR_SCRATCH, x31
	asm_per_cpu sp, overflow_stack, x31
	li x31, OVERFLOW_STACK_SIZE
	add sp, sp, x31
	csrrw x31, CSR_SCRATCH, x31
	addi sp, sp, -PT_SIZE_ON_STACK
	REG_S x1, PT_RA(sp)
	REG_S x3, PT_GP(sp)
	REG_S x5, PT_T0(sp)
	save_from_x6_to_x31
	REG_L t0, TASK_TI_KERNEL_SP(tp)
	REG_S t0, PT_SP(sp)
	REG_S tp, PT_TP(sp)
	csrr t0, CSR_EPC
	REG_S t0, PT_EPC(sp)
	csrr t0, CSR_STATUS
	REG_S t0, PT_STATUS(sp)
	csrr t0, CSR_CAUSE
	REG_S t0, PT_CAUSE(sp)
	REG_S zero, PT_BADADDR(sp)
	csrw CSR_SCRATCH, zero
	load_global_pointer
	scs_load_current
	mv a0, sp
	tail handle_bad_stack
#endif
SYM_CODE_END(nacre_gate_entry)
ASM_NOKPROBE(nacre_gate_entry)

SYM_CODE_START(nacre_gate_return)
	csrci CSR_STATUS, SR_SIE
#ifdef CONFIG_GCC_PLUGIN_STACKLEAK
	call stackleak_erase_on_task_stack
#endif
	addi t0, sp, 2 * PT_SIZE_ON_STACK
	REG_S t0, TASK_TI_KERNEL_SP(tp)
	scs_save_current
	csrw CSR_SCRATCH, zero
	/* Nested ordinary S traps overwrite SPA; reconstruct it at this exit. */
	li t0, NACRE_ASSTATUS_SPA
#ifndef CONFIG_NACRE_SW_BASELINE
	csrs NACRE_CSR_ASSTATUS, t0
#endif
	REG_L t0, PT_STATUS(sp)
	li t1, ~(SR_SIE | SR_SPIE | SR_SUM | SR_FS_VS)
	and t0, t0, t1
	ori t0, t0, SR_SPP
	csrw CSR_STATUS, t0
	REG_L t0, PT_EPC(sp)
	/* Clear LR; the AS vector is selected by hardware, not this saved EPC. */
	REG_SC zero, t0, PT_EPC(sp)
	REG_L a0, PT_A0(sp)
	REG_L a1, PT_A1(sp)
	REG_L a2, PT_A2(sp)
	REG_L a7, PT_A7(sp)
	REG_L sp, PT_SP(sp)
	/* S returns the native result as a scalar; AS never loads the public frame. */
	REG_L a3, PT_A0(a2)
	REG_L a4, PT_T6(a2)
#ifdef CONFIG_NACRE_SW_BASELINE
	mv t6, a7
	li a6, NACRE_SW_ENTER_ENCLAVE
	li a7, NACRE_SBI_REGISTER_EXT
	ecall
	unimp
#else
	sret
#endif
SYM_CODE_END(nacre_gate_return)
ASM_NOKPROBE(nacre_gate_return)
