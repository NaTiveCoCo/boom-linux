/* Cumulative RV64 profiling; inclusive cycles include scheduling and nested M. */
#ifndef _ASM_NACRE_PROFILE_H
#define _ASM_NACRE_PROFILE_H
#ifdef NACRE_PROFILE
#include <linux/atomic.h>
#include <linux/irqflags.h>
#include <asm/csr.h>
struct nacre_s_prof {
    atomic64_t gate_cnt;
    atomic64_t gate_cyc;
    atomic64_t gate_sc_cnt;
    atomic64_t gate_sc_cyc;
    atomic64_t gate_pf_cnt;
    atomic64_t gate_pf_cyc;
    atomic64_t gate_fixup_cnt;
    atomic64_t gate_fixup_cyc;
    atomic64_t gate_irq_cnt;
    atomic64_t gate_irq_cyc;
    atomic64_t s_anon_zero_cnt;
    atomic64_t s_anon_zero_cyc;
    atomic64_t take_vma_cnt;
    atomic64_t take_vma_pages;
    atomic64_t take_vma_cyc;
    atomic64_t mprot_cnt;
    atomic64_t mprot_pages;
    atomic64_t mprot_cyc;
    atomic64_t fork_mm_cnt;
    atomic64_t fork_mm_cyc;
    atomic64_t zap_mm_cnt;
    atomic64_t zap_mm_cyc;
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
struct nacre_s_timer { unsigned long start; atomic64_t *cycles; };
static inline unsigned long nacre_prof_cycle(void)
{
    unsigned long cycle;
    asm volatile("csrr %0, cycle" : "=r"(cycle) : : "memory");
    return cycle;
}
static inline void nacre_prof_add(atomic64_t *counter, unsigned long value)
{
    atomic64_add(value, counter);
}
static inline unsigned long nacre_prof_delta(unsigned long end, unsigned long start)
{
    /* Guard against cross-hart mcycle skew after SMP task migration. */
    return end > start ? end - start : 0;
}
static inline void nacre_prof_timer_end(struct nacre_s_timer *timer)
{
    if (timer->cycles)
        nacre_prof_add(timer->cycles, nacre_prof_delta(nacre_prof_cycle(), timer->start));
}
#define NACRE_S_TIMER(field, enabled) \
    struct nacre_s_timer prof_timer __attribute__((cleanup(nacre_prof_timer_end))) = \
        { nacre_prof_cycle(), (enabled) ? &nacre_s_prof.field : NULL }
#endif
#endif
