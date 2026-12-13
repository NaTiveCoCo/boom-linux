/* Cumulative RV64 profiling; inclusive cycles include scheduling and nested M. */
#ifndef _ASM_NACRE_PROFILE_H
#define _ASM_NACRE_PROFILE_H
#ifdef NACRE_PROFILE
#include <linux/irqflags.h>
#include <asm/csr.h>
struct nacre_s_prof {
    unsigned long gate_cnt;
    unsigned long gate_cyc;
    unsigned long gate_sc_cnt;
    unsigned long gate_sc_cyc;
    unsigned long gate_pf_cnt;
    unsigned long gate_pf_cyc;
    unsigned long gate_fixup_cnt;
    unsigned long gate_fixup_cyc;
    unsigned long gate_irq_cnt;
    unsigned long gate_irq_cyc;
    unsigned long s_anon_zero_cnt;
    unsigned long s_anon_zero_cyc;
    unsigned long take_vma_cnt;
    unsigned long take_vma_pages;
    unsigned long take_vma_cyc;
    unsigned long mprot_cnt;
    unsigned long mprot_pages;
    unsigned long mprot_cyc;
    unsigned long fork_mm_cnt;
    unsigned long fork_mm_cyc;
    unsigned long zap_mm_cnt;
    unsigned long zap_mm_cyc;
};
extern struct nacre_s_prof nacre_s_prof;
struct mm_struct;
struct task_struct;
void nacre_prof_mm_acquire(struct mm_struct *mm);
void nacre_prof_mm_release(struct mm_struct *mm);
void nacre_prof_task_gate_end(struct task_struct *task);
void nacre_prof_gate_begin(void);
void nacre_prof_gate_end(void);
void nacre_prof_gate_sub_begin(unsigned int kind);
void nacre_prof_gate_sub_end(void);
/* A local scope timer handles early returns as well as successful operations. */
struct nacre_s_timer { unsigned long start; unsigned long *cycles; };
static inline unsigned long nacre_prof_cycle(void)
{
    unsigned long cycle;
    asm volatile("csrr %0, cycle" : "=r"(cycle) : : "memory");
    return cycle;
}
static inline void nacre_prof_add(unsigned long *counter, unsigned long value)
{
    unsigned long flags;
    local_irq_save(flags);
    *counter += value;
    local_irq_restore(flags);
}
static inline void nacre_prof_timer_end(struct nacre_s_timer *timer)
{
    if (timer->cycles)
        nacre_prof_add(timer->cycles, nacre_prof_cycle() - timer->start);
}
#define NACRE_S_TIMER(field, enabled) \
    struct nacre_s_timer prof_timer __attribute__((cleanup(nacre_prof_timer_end))) = \
        { nacre_prof_cycle(), (enabled) ? &nacre_s_prof.field : NULL }
#endif
#endif
