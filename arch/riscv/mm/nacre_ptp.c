#ifdef NACRE_PROFILE
#include <asm/nacre_profile.h>
#endif
// SPDX-License-Identifier: GPL-2.0-only
#include <linux/export.h>
#include <linux/hardirq.h>
#include <linux/mm.h>
#include <linux/percpu.h>
#include <linux/sched.h>
#include <asm/csr.h>
#include <asm/tlb.h>
#include <asm/nacre.h>
#include <asm/nacre_registration.h>
#include <asm/nacre_ptp.h>
#include <linux/nacre_shmem.h>
#include <asm/sbi.h>

#define PTP_ALLOC 3
#define PTP_CANCEL 4
#define PTP_LINK 5
#define PTP_UNLINK 6
#define PTP_FREE 7
#define PTP_UPDATE 8
#define PTP_POOL_BASE 9
#define PTP_POOL_END 10
#define ROOT_RETIRE 11
#define ROOT_READ 12
#define PTP_ENOMEM SBI_ERR_NO_SHMEM

/* The firmware's reserved PTP interval is fixed for this boot: [base, end). */
unsigned long nacre_ptp_pool_base __read_mostly;
unsigned long nacre_ptp_pool_end __read_mostly;
EXPORT_SYMBOL(nacre_ptp_pool_base);
EXPORT_SYMBOL(nacre_ptp_pool_end);

static struct sbiret call(unsigned long fid, unsigned long root,
                          unsigned long b, unsigned long c, unsigned long d)
{
	return sbi_ecall(NACRE_SBI_REGISTER_EXT, fid, root, b, c, d, 0, 0);
}

static unsigned long checked(unsigned long fid, unsigned long root,
                             unsigned long b, unsigned long c, unsigned long d)
{
	struct sbiret ret = call(fid, root, b, c, d);
	if (ret.error)
		panic("NACRE PTP protocol fid=%lu error=%ld", fid, ret.error);
	return ret.value;
}

bool nacre_mm_private(struct mm_struct *mm)
{
	return mm && mm->context.nacre_private;
}

bool nacre_mm_managed(struct mm_struct *mm)
{
	return mm && mm->context.nacre_cid;
}

static noinline void nacre_mm_started(void)
{
    asm volatile("nop" ::: "memory");
}

static void nacre_ptp_pool_init(void)
{
	static DEFINE_MUTEX(lock);
	unsigned long base, end;

	if (likely(smp_load_acquire(&nacre_ptp_pool_base)))
		return;
	mutex_lock(&lock);
	if (!READ_ONCE(nacre_ptp_pool_base)) {
		base = checked(PTP_POOL_BASE, 0, 0, 0, 0);
		end = checked(PTP_POOL_END, 0, 0, 0, 0);
		BUG_ON(!base || end <= base || !PAGE_ALIGNED(base | end));
		WRITE_ONCE(nacre_ptp_pool_end, end);
		smp_store_release(&nacre_ptp_pool_base, base);
	}
	mutex_unlock(&lock);
}

int nacre_mm_init(struct mm_struct *mm, bool fork)
{
	if (current->thread.nacre_flag == NACRE_IDLE)
		return 0;
	BUG_ON((current->thread.nacre_flag != NACRE_REQUESTED && current->thread.nacre_flag != NACRE_HANDOFF) || mm == current->mm ||
	       mm->context.nacre_cid ||
	       !current->thread.nacre_cid || (csr_read(CSR_SATP) >> 60) != 8);
	nacre_ptp_pool_init();
	/* Admit an independent empty root before any ELF/stack PTP allocation. */
	if (current->thread.nacre_flag == NACRE_REQUESTED) {
		struct sbiret ret = sbi_ecall(NACRE_SBI_REGISTER_EXT,
			NACRE_CONTAINER_ADMIT, __pa(mm->pgd),
			current->thread.nacre_cid, 0, 0, 0, 0);
		if (ret.error == SBI_ERR_NO_SHMEM)
			return -ENOMEM;
		BUG_ON(ret.error);
	}
	mm->context.nacre_cid = current->thread.nacre_cid;
    if (current->thread.nacre_flag == NACRE_HANDOFF) {
        BUG_ON(sbi_ecall(NACRE_SBI_REGISTER_EXT, fork ? 0x40 : 0x43,
                        __pa(mm->pgd), fork ? 0 : task_pid_vnr(current), 0, 0, 0, 0).error);
        /* Exec constructs new public ELF pages, then seals them before AS entry. */
        mm->context.nacre_private = fork;
        if (fork)
            nacre_clean_pool_mm_get();
#ifdef NACRE_PROFILE
        if (fork) nacre_prof_mm_acquire(mm);
#endif
    }
    nacre_mm_started();
    return 0;
}

void nacre_mm_discard(struct mm_struct *mm)
{
    BUG_ON(!nacre_mm_managed(mm) || mm->context.nacre_prepared);
    /* All PTPs have returned before pgd_free; also covers construction without a PTP. */
    unsigned long run = nacre_shmem_run(mm);
    BUG_ON(sbi_ecall(NACRE_SBI_REGISTER_EXT, 0x42, __pa(mm->pgd), 0, 0, 0, 0, 0).error);
    nacre_shmem_run_cleanup(run);
#ifdef NACRE_PROFILE
    nacre_prof_mm_release(mm);
#endif
}

struct ptdesc *nacre_ptp_alloc(struct mm_struct *mm, unsigned int level)
{
	struct sbiret ret;
	struct ptdesc *ptdesc;
	BUG_ON(!nacre_mm_managed(mm) || level > 1);
	ret = call(PTP_ALLOC, __pa(mm->pgd), level, mm->context.nacre_cid, 0);
	if (ret.error == PTP_ENOMEM)
		return NULL;
	if (ret.error)
		panic("NACRE PTP allocation failed: %ld", ret.error);
	BUG_ON(ret.value < PFN_DOWN(READ_ONCE(nacre_ptp_pool_base)) ||
	       ret.value >= PFN_DOWN(READ_ONCE(nacre_ptp_pool_end)));
	ptdesc = page_ptdesc(pfn_to_page(ret.value));
	BUG_ON(!PageReserved(ptdesc_page(ptdesc)) || ptdesc->pt_mm);
	if (!(level ? pagetable_pmd_ctor(ptdesc) : pagetable_pte_ctor(ptdesc))) {
		checked(PTP_CANCEL, __pa(mm->pgd), ret.value, 0, 0);
		return NULL;
	}
	/* Generic leaf helpers without an mm recover the target from its descriptor. */
	ptdesc->pt_mm = mm;
	return ptdesc;
}

static unsigned long nacre_ptdesc_raw_ptl(struct ptdesc *ptdesc)
{
	return READ_ONCE(*(unsigned long *)&ptdesc->ptl);
}

void nacre_ptp_dtor(struct ptdesc *ptdesc, unsigned long pfn,
		    unsigned int level, const char *tag)
{
	unsigned long old_ptl = nacre_ptdesc_raw_ptl(ptdesc);

	if (level == 1)
		pagetable_pmd_dtor(ptdesc);
	else
		pagetable_pte_dtor(ptdesc);

	/*
	 * Pool-backed PTPs skip buddy free, so they never get prep_new_page().
	 * Reset the split-ptlock storage explicitly to make the next ctor
	 * observe the same zero state that the allocator would have provided.
	 */
	WRITE_ONCE(*(unsigned long *)&ptdesc->ptl, 0);
	nacre_debug("[Linux]: %s: reclaimed pfn=%lx level=%u old_ptl=%lx new_ptl=%lx\n",
		   tag, pfn, level, old_ptl,
		   nacre_ptdesc_raw_ptl(ptdesc));
}
EXPORT_SYMBOL(nacre_ptp_dtor);

static bool nacre_ptp_owned(struct mm_struct *mm, struct ptdesc *ptdesc,
			    unsigned int level)
{
	if (!nacre_ptp_contains(ptdesc_address(ptdesc)))
		return false;
	BUG_ON(!nacre_mm_managed(mm) || ptdesc->pt_mm != mm || level > 1);
	return true;
}

/* Never-installed tables have no concurrent walkers. */
bool nacre_ptp_cancel(struct mm_struct *mm, struct ptdesc *ptdesc, unsigned int level)
{
	unsigned long pfn;

	if (!nacre_ptp_owned(mm, ptdesc, level))
		return false;
	pfn = page_to_pfn(ptdesc_page(ptdesc));
	nacre_ptp_dtor(ptdesc, pfn, level, "nacre_ptp_cancel");
	ptdesc->pt_mm = NULL;
	checked(PTP_CANCEL, __pa(mm->pgd), pfn, 0, 0);
	return true;
}

void nacre_ptp_flush_tlb(struct mmu_gather *tlb)
{
	unsigned int i;

	if (!tlb->nacre_ptp_nr)
		return;
	/* M fences hardware translations at UNLINK. Its IPIs cannot wait
	 * for IRQ-disabled Linux page-table walkers before pool reuse.
	 */
	BUG_ON(irqs_disabled());
	tlb_remove_table_sync_one();
	for (i = 0; i < tlb->nacre_ptp_nr; i++) {
		struct ptdesc *ptdesc = tlb->nacre_ptps[i];
		unsigned long pfn = page_to_pfn(ptdesc_page(ptdesc));

		BUG_ON(ptdesc->pt_mm != tlb->mm);
		nacre_ptp_dtor(ptdesc, pfn, tlb->nacre_ptp_levels[i],
			       "nacre_ptp_release_batch");
		ptdesc->pt_mm = NULL;
		checked(PTP_FREE, __pa(tlb->mm->pgd), pfn, 0, 0);
	}
	tlb->nacre_ptp_nr = 0;
}

bool nacre_ptp_release_tlb(struct mmu_gather *tlb, struct ptdesc *ptdesc,
			   unsigned int level)
{
	unsigned int nr = tlb->nacre_ptp_nr;

	if (!nacre_ptp_owned(tlb->mm, ptdesc, level))
		return false;
	BUG_ON(nr >= ARRAY_SIZE(tlb->nacre_ptps));
	tlb->nacre_ptps[nr] = ptdesc;
	tlb->nacre_ptp_levels[nr] = level;
	if (++tlb->nacre_ptp_nr == ARRAY_SIZE(tlb->nacre_ptps))
		nacre_ptp_flush_tlb(tlb);
	return true;
}

bool nacre_ptp_populate(struct mm_struct *mm, void *slot, unsigned long pfn)
{
	if (!nacre_ptp_contains(pfn_to_virt(pfn)))
		return false;
	BUG_ON(!nacre_mm_managed(mm) || page_ptdesc(pfn_to_page(pfn))->pt_mm != mm);
	checked(PTP_LINK, __pa(mm->pgd), __pa(slot), pfn, 0);
	return true;
}

void nacre_ptp_unlink(struct mm_struct *mm, void *slot, unsigned long pfn)
{
	BUG_ON(!nacre_mm_managed(mm));
	checked(PTP_UNLINK, __pa(mm->pgd), __pa(slot), pfn, 0);
}

unsigned long nacre_ptp_update(void *slot, unsigned long value, unsigned long op)
{
	struct mm_struct *mm = virt_to_ptdesc(slot)->pt_mm;
	BUG_ON(!nacre_ptp_contains(slot) || !nacre_mm_managed(mm));
	/* Leaf PTPs are readable in S; the caller holds the native PTE lock. */
	unsigned long old = READ_ONCE(*(unsigned long *)slot);
	unsigned long retired;
	bool remove = !op && !value && pte_nacre(__pte(old));

	if (remove)
		BUG_ON(!PageNacre(pte_page(__pte(old))));
	retired = checked(PTP_UPDATE, __pa(mm->pgd), __pa(slot), value, op);
	if (remove)
		nacre_private_released(old, retired);
	else
		BUG_ON(retired);
	if (op == 2)
		return 0;
	return old;
}

/* Per-CPU page-aligned batch snapshots; callers hold PTE spinlocks in task context
 * (preemption disabled on non-RT, never in hardirq/softirq). Each snapshot fits
 * wholly inside one physically contiguous 4 KiB page. */
struct nacre_fork_ctx {
	struct mm_struct *mm;
	void *l0;
	bool active;
};

static DEFINE_PER_CPU_PAGE_ALIGNED(struct nacre_ptp_fork_batch, nacre_fork_batch);
static DEFINE_PER_CPU_PAGE_ALIGNED(struct nacre_ptp_zap_batch, nacre_zap_batch);
static DEFINE_PER_CPU_PAGE_ALIGNED(struct nacre_ptp_update_batch, nacre_update_batch);
static DEFINE_PER_CPU(struct nacre_fork_ctx, nacre_fork_ctx);
static DEFINE_PER_CPU(bool, nacre_zap_active);
static_assert(sizeof(struct nacre_ptp_fork_batch) <= PAGE_SIZE &&
	      sizeof(struct nacre_ptp_zap_batch) <= PAGE_SIZE);
static_assert(NACRE_PTP_BATCH_MAX == BITS_PER_LONG);
static_assert(!IS_ENABLED(CONFIG_PREEMPT_RT));

static __always_inline bool nacre_batch_bad_context(void)
{
	return in_interrupt() || (IS_ENABLED(CONFIG_PREEMPT_COUNT) && !in_atomic());
}

void nacre_ptp_fork_begin(struct mm_struct *mm, void *l0)
{
	struct nacre_fork_ctx *ctx;
	struct nacre_ptp_fork_batch *batch;

	BUG_ON(nacre_batch_bad_context() || !nacre_mm_managed(mm) ||
	       mm->context.nacre_prepared || !nacre_ptp_contains(l0));
	preempt_disable();
	ctx = this_cpu_ptr(&nacre_fork_ctx);
	batch = this_cpu_ptr(&nacre_fork_batch);
	BUG_ON(ctx->active || batch->count || batch->wrprotect_mask);
	BUG_ON(virt_to_ptdesc(l0)->pt_mm != mm);
	ctx->active = true;
	ctx->mm = mm;
	ctx->l0 = (void *)((unsigned long)l0 & PAGE_MASK);
}

void nacre_ptp_fork_flush(void)
{
	struct nacre_fork_ctx *ctx;
	struct nacre_ptp_fork_batch *batch;

	BUG_ON(nacre_batch_bad_context());
	ctx = this_cpu_ptr(&nacre_fork_ctx);
	batch = this_cpu_ptr(&nacre_fork_batch);
	BUG_ON(!ctx->active);
	if (!batch->count)
		return;
	checked(NACRE_PTP_FORK_BATCH, __pa(ctx->mm->pgd), __pa(ctx->l0),
		per_cpu_ptr_to_phys(batch), batch->count);
	batch->count = 0;
	batch->wrprotect_mask = 0;
}

void nacre_ptp_fork_end(void)
{
	struct nacre_fork_ctx *ctx;

	nacre_ptp_fork_flush();
	ctx = this_cpu_ptr(&nacre_fork_ctx);
	ctx->active = false;
	ctx->mm = NULL;
	ctx->l0 = NULL;
	preempt_enable();
}

void nacre_ptp_fork_add(struct mm_struct *mm, unsigned long addr, void *slot,
			unsigned long value, bool wrprotect)
{
	struct nacre_fork_ctx *ctx;
	struct nacre_ptp_fork_batch *batch;
	pte_t pte = __pte(value);
	unsigned long idx = ((unsigned long)slot & ~PAGE_MASK) / sizeof(pte_t);

	BUG_ON(nacre_batch_bad_context());
	ctx = this_cpu_ptr(&nacre_fork_ctx);
	batch = this_cpu_ptr(&nacre_fork_batch);
	BUG_ON(!ctx->active || mm != ctx->mm ||
	       ((unsigned long)slot & PAGE_MASK) != (unsigned long)ctx->l0 ||
	       !pte_none(ptep_get(slot)) || !pte_present(pte) || !pte_nacre(pte) || pte_special(pte));
	BUG_ON(batch->count && idx <= batch->indices[batch->count - 1]);
	page_table_check_ptes_set(mm, slot, pte, 1);
	if (pte_exec(pte)) flush_icache_pte(mm, pte);
	if (wrprotect)
		batch->wrprotect_mask |= 1UL << batch->count;
	batch->indices[batch->count] = idx;
	batch->entries_pte[batch->count++] = value;
	if (batch->count == NACRE_PTP_BATCH_MAX)
		nacre_ptp_fork_flush();
	(void)addr;
}

unsigned long nacre_ptp_zap_batch(struct mm_struct *mm, void *l0,
				 const unsigned short *indices, unsigned long count,
				 unsigned long budget, unsigned long *pooled)
{
	struct nacre_ptp_zap_batch *batch;
	bool *active;
	unsigned long retired;

	BUG_ON(nacre_batch_bad_context() || !nacre_mm_managed(mm) ||
	       !nacre_ptp_contains(l0) || virt_to_ptdesc(l0)->pt_mm != mm ||
	       !count || count > NACRE_PTP_BATCH_MAX);
	preempt_disable();
	active = this_cpu_ptr(&nacre_zap_active);
	batch = this_cpu_ptr(&nacre_zap_batch);
	BUG_ON(*active);
	*active = true;
	BUG_ON(budget > count);
	batch->pool_budget = budget;
	batch->pooled_mask = 0;
	batch->count = count;
	memcpy(batch->indices, indices, count * sizeof(*indices));
	retired = checked(NACRE_PTP_ZAP_BATCH, __pa(mm->pgd), __pa(l0) & PAGE_MASK,
			  per_cpu_ptr_to_phys(batch), count);
	*pooled = batch->pooled_mask;
	BUG_ON((retired & *pooled) || hweight_long(*pooled) > budget ||
	       (count < BITS_PER_LONG && ((retired | *pooled) >> count)));
	*active = false;
	preempt_enable();
	return retired;
}

void nacre_ptp_update_batch(struct mm_struct *mm, void *l0,
			    const unsigned short *indices, const unsigned long *values,
			    unsigned long count)
{
	struct nacre_ptp_update_batch *batch;

	BUG_ON(nacre_batch_bad_context() || !nacre_mm_private(mm) ||
	       !nacre_ptp_contains(l0) || virt_to_ptdesc(l0)->pt_mm != mm ||
	       !PAGE_ALIGNED(l0) || !count || count > NACRE_PTP_BATCH_MAX);
	preempt_disable();
	batch = this_cpu_ptr(&nacre_update_batch);
	BUG_ON(batch->count);
	batch->count = count;
	memcpy(batch->indices, indices, count * sizeof(*indices));
	memcpy(batch->entries_pte, values, count * sizeof(*values));
	BUG_ON(checked(NACRE_PTP_UPDATE_BATCH, __pa(mm->pgd), __pa(l0),
		       per_cpu_ptr_to_phys(batch), count));
	batch->count = 0;
	preempt_enable();
}

/* Test the root slot, not a VMA identity: free_pgtables may merge ranges. */
bool nacre_agent_slot(struct mm_struct *mm, unsigned long addr)
{
	return mm->context.nacre_prepared &&
	       addr >= NACRE_AGENT_VA_BASE && addr < NACRE_AGENT_VA_SLOT_END;
}

void nacre_root_retire(struct mm_struct *mm)
{
	BUG_ON(!nacre_mm_managed(mm) || !mm->context.nacre_prepared ||
	       atomic_read(&mm->mm_users) || current->active_mm == mm);
	unsigned long run = nacre_shmem_run(mm);
	checked(ROOT_RETIRE, __pa(mm->pgd), 0, 0, 0);
	nacre_shmem_run_cleanup(run);
	mm->context.nacre_prepared = 0;
	/* Early exec retirement must not issue DISCARD again at pgd_free. */
	mm->context.nacre_cid = 0;
#ifdef NACRE_PROFILE
    BUG_ON(!nacre_mm_private(mm));
    nacre_prof_mm_release(mm);
#endif
	asm volatile(".global nacre_root_retired\nnacre_root_retired: nop" ::: "memory");
}

/* An exiting task may borrow a different active_mm after a normal reschedule. */
unsigned long nacre_root_entry(struct mm_struct *mm, unsigned long addr)
{
	unsigned long satp, val;

	BUG_ON(!nacre_mm_managed(mm) || !mm->context.nacre_prepared ||
	       pgtable_l4_enabled || pgtable_l5_enabled || addr >= (1UL << 38));
	preempt_disable();
	satp = csr_read(CSR_SATP);
	if ((satp >> 60) == 8 && (satp & SATP_PPN) == (__pa(mm->pgd) >> PAGE_SHIFT)) {
		val = READ_ONCE(pgd_val(*pgd_offset(mm, addr)));
		preempt_enable();
		return val;
	}
	preempt_enable();
	return checked(ROOT_READ, __pa(mm->pgd), addr >> 30, 0, 0);
}
