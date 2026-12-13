#ifdef NACRE_PROFILE
#include <linux/bug.h>
#include <linux/mm.h>
#include <linux/printk.h>
#include <linux/sched.h>
#include <asm/nacre_profile.h>

struct nacre_s_prof nacre_s_prof;
static unsigned long nacre_active_mms, dump_seq;

/* Caller holds local IRQs disabled on the single hart. */
static void nacre_prof_dump(void)
{
    dump_seq++;
    pr_info("NACRE_PROF_S dump=%lu"
            " gate_cnt=%lu"
            " gate_cyc=%lu"
            " gate_sc_cnt=%lu"
            " gate_sc_cyc=%lu"
            " gate_pf_cnt=%lu"
            " gate_pf_cyc=%lu"
            " gate_fixup_cnt=%lu"
            " gate_fixup_cyc=%lu"
            " gate_irq_cnt=%lu"
            " gate_irq_cyc=%lu"
            " s_anon_zero_cnt=%lu"
            " s_anon_zero_cyc=%lu"
            " take_vma_cnt=%lu"
            " take_vma_pages=%lu"
            " take_vma_cyc=%lu"
            " mprot_cnt=%lu"
            " mprot_pages=%lu"
            " mprot_cyc=%lu"
            " fork_mm_cnt=%lu"
            " fork_mm_cyc=%lu"
            " zap_mm_cnt=%lu"
            " zap_mm_cyc=%lu"
            "\n", dump_seq,
            nacre_s_prof.gate_cnt,
            nacre_s_prof.gate_cyc,
            nacre_s_prof.gate_sc_cnt,
            nacre_s_prof.gate_sc_cyc,
            nacre_s_prof.gate_pf_cnt,
            nacre_s_prof.gate_pf_cyc,
            nacre_s_prof.gate_fixup_cnt,
            nacre_s_prof.gate_fixup_cyc,
            nacre_s_prof.gate_irq_cnt,
            nacre_s_prof.gate_irq_cyc,
            nacre_s_prof.s_anon_zero_cnt,
            nacre_s_prof.s_anon_zero_cyc,
            nacre_s_prof.take_vma_cnt,
            nacre_s_prof.take_vma_pages,
            nacre_s_prof.take_vma_cyc,
            nacre_s_prof.mprot_cnt,
            nacre_s_prof.mprot_pages,
            nacre_s_prof.mprot_cyc,
            nacre_s_prof.fork_mm_cnt,
            nacre_s_prof.fork_mm_cyc,
            nacre_s_prof.zap_mm_cnt,
            nacre_s_prof.zap_mm_cyc);
}

void nacre_prof_mm_acquire(struct mm_struct *mm)
{
    unsigned long flags;
    local_irq_save(flags);
    BUG_ON(mm->context.nacre_prof_active);
    BUG_ON(nacre_active_mms == ~0UL);
    mm->context.nacre_prof_active = true;
    nacre_active_mms++;
    local_irq_restore(flags);
}

/* Early exec retirement and final pgd_free may release the same mm. */
void nacre_prof_mm_release(struct mm_struct *mm)
{
    unsigned long flags;
    local_irq_save(flags);
    if (!mm || !mm->context.nacre_prof_active) {
        local_irq_restore(flags);
        return;
    }
    mm->context.nacre_prof_active = false;
    BUG_ON(!nacre_active_mms);
    if (!--nacre_active_mms)
        nacre_prof_dump();
    local_irq_restore(flags);
}

void nacre_prof_gate_begin(void)
{
    BUG_ON(current->thread.nacre_prof_gate_start);
    current->thread.nacre_prof_gate_start = nacre_prof_cycle();
    nacre_prof_add(&nacre_s_prof.gate_cnt, 1);
}

static unsigned long *sub_counter(unsigned int kind, bool cycles)
{
    switch (kind) {
    case 1: return cycles ? &nacre_s_prof.gate_sc_cyc : &nacre_s_prof.gate_sc_cnt;
    case 2: return cycles ? &nacre_s_prof.gate_pf_cyc : &nacre_s_prof.gate_pf_cnt;
    case 3: return cycles ? &nacre_s_prof.gate_fixup_cyc : &nacre_s_prof.gate_fixup_cnt;
    case 4: return cycles ? &nacre_s_prof.gate_irq_cyc : &nacre_s_prof.gate_irq_cnt;
    default: BUG();
    }
}

void nacre_prof_gate_sub_begin(unsigned int kind)
{
    BUG_ON(current->thread.nacre_prof_sub_kind);
    current->thread.nacre_prof_sub_kind = kind;
    current->thread.nacre_prof_sub_start = nacre_prof_cycle();
    nacre_prof_add(sub_counter(kind, false), 1);
}

void nacre_prof_gate_sub_end(void)
{
    unsigned int kind = current->thread.nacre_prof_sub_kind;
    if (!kind) return;
    nacre_prof_add(sub_counter(kind, true),
                   nacre_prof_cycle() - current->thread.nacre_prof_sub_start);
    current->thread.nacre_prof_sub_kind = 0;
}

/* Close after exec preparation or the dead task's final context switch. */
void nacre_prof_task_gate_end(struct task_struct *task)
{
    unsigned long flags, now;
    unsigned int kind;

    local_irq_save(flags);
    if (!task->thread.nacre_prof_gate_start) {
        local_irq_restore(flags);
        return;
    }
    now = nacre_prof_cycle();
    kind = task->thread.nacre_prof_sub_kind;
    if (kind) {
        *sub_counter(kind, true) += now - task->thread.nacre_prof_sub_start;
        task->thread.nacre_prof_sub_kind = 0;
    }
    nacre_s_prof.gate_cyc += now - task->thread.nacre_prof_gate_start;
    task->thread.nacre_prof_gate_start = 0;
    /* The zero-mm dump may precede the last non-returning gate's close. */
    if (!nacre_active_mms)
        nacre_prof_dump();
    local_irq_restore(flags);
}

void nacre_prof_gate_end(void)
{
    nacre_prof_task_gate_end(current);
}
#endif
