#ifdef NACRE_PROFILE
#include <asm/nacre_profile.h>
#endif
// SPDX-License-Identifier: GPL-2.0-only
/* Linux owns allocation/accounting; M owns private data and PTE commits. */
#include <linux/mm.h>
#include <linux/memcontrol.h>
#include <linux/pagewalk.h>
#include <linux/pagemap.h>
#include <linux/rmap.h>
#include <linux/swap.h>
#include <asm/nacre.h>
#include <asm/nacre_ptp.h>
#include <asm/nacre_registration.h>
#include <asm/sbi.h>

int nacre_protnone_reserve(struct mm_struct *mm, unsigned long start, unsigned long end)
{
	struct sbiret ret = sbi_ecall(NACRE_SBI_REGISTER_EXT, 16,
				     __pa(mm->pgd), start, end, 0, 0, 0);
	if (ret.error == SBI_ERR_NO_SHMEM)
		return -ENOMEM;
	BUG_ON(ret.error);
	return 0;
}

void nacre_protnone_finish(struct mm_struct *mm, unsigned long start,
			   unsigned long end, bool abort)
{
	struct sbiret ret = sbi_ecall(NACRE_SBI_REGISTER_EXT, 17,
				     __pa(mm->pgd), start, end, abort, 0, 0);
	BUG_ON(ret.error);
}

/* M reports final retirement; a shared PFN keeps its one protection reference. */
void nacre_private_released(unsigned long old, unsigned long retired)
{
	struct page *page = pfn_to_page(pte_pfn(__pte(old)));
	/* Another hart may already have completed the last unmap. Only
	 * the retirement owner may rely on the protection pin after SBI.
	 */
	BUG_ON(!pte_nacre(__pte(old)) || retired > 1);
	if (retired) {
		BUG_ON(!PageNacre(page) || page->private == NACRE_RO_CACHE_MAGIC);
		ClearPageNacre(page);
		/* The last PTE was revoked, fenced and scrubbed before NORMAL. */
		put_page(page);
	}
}

static bool nacre_claim_reuses(unsigned long op)
{
	return op == NACRE_LEAF_REUSE_CLEAN || op == NACRE_LEAF_COPY_REUSE ||
	       op == NACRE_LEAF_RO_SEAL_REUSE || op == NACRE_LEAF_COW_REPLACE_REUSE;
}

static void nacre_claim_pin(struct page *page, unsigned long op)
{
	BUG_ON(PageCompound(page) || PageReserved(page) ||
	       is_zero_pfn(page_to_pfn(page)));
	if (op == NACRE_LEAF_RO_MAP) {
		BUG_ON(!PageNacre(page) || page->private != NACRE_RO_CACHE_MAGIC ||
		       page_count(page) < 3);
		return;
	}
	if (nacre_claim_reuses(op)) {
		BUG_ON(!PageNacre(page) || page->private != NACRE_CLEAN_POOL_MAGIC);
	} else {
		BUG_ON(PageNacre(page));
		SetPageNacre(page);
	}
	/* The extra reference also defeats refcount-based migration freeze. */
	get_page(page);
}

static DEFINE_PER_CPU_PAGE_ALIGNED(struct nacre_ptp_claim_batch, nacre_claim_batch);
static DEFINE_PER_CPU(bool, nacre_claim_active);

void nacre_private_claim_batch(struct mm_struct *mm, pte_t *l0_base,
		struct page **pages, const unsigned short *indices,
		const unsigned short *ops, const unsigned long *values,
		const unsigned long *sources, unsigned long count)
{
	struct nacre_ptp_claim_batch *batch;
	unsigned long i, reused = 0;
	struct sbiret ret;
	bool *active;

	BUG_ON(in_interrupt() || (IS_ENABLED(CONFIG_PREEMPT_COUNT) && !in_atomic()) ||
	       !nacre_mm_managed(mm) || !nacre_ptp_contains(l0_base) ||
	       !PAGE_ALIGNED(l0_base) || virt_to_ptdesc(l0_base)->pt_mm != mm ||
	       !count || count > NACRE_PTP_BATCH_MAX);
	preempt_disable();
	active = this_cpu_ptr(&nacre_claim_active);
	BUG_ON(*active);
	*active = true;
	batch = this_cpu_ptr(&nacre_claim_batch);
	batch->count = count;
	for (i = 0; i < count; i++) {
		BUG_ON(indices[i] >= PTRS_PER_PTE ||
		       page_to_pfn(pages[i]) != pte_pfn(__pte(values[i])));
		nacre_claim_pin(pages[i], ops[i]);
		batch->entries[i] = (struct nacre_ptp_claim_entry) {
			.index = indices[i], .op = ops[i],
			.value = values[i], .source = sources[i],
		};
	}
	ret = sbi_ecall(NACRE_SBI_REGISTER_EXT, NACRE_LEAF_CLAIM_BATCH,
			__pa(mm->pgd), __pa(l0_base), per_cpu_ptr_to_phys(batch),
			count, 0, 0);
	BUG_ON(ret.error || ret.value);
	for (i = 0; i < count; i++) {
		if (nacre_claim_reuses(ops[i])) {
			pages[i]->private = 0;
			reused++;
		}
	}
	nacre_clean_pool_release(reused);
	*active = false;
	preempt_enable();
}

void nacre_private_claim(struct mm_struct *mm, void *slot, unsigned long value,
			 unsigned long source, unsigned long op)
{
	struct page *page = pfn_to_page(pte_pfn(__pte(value)));
	struct sbiret ret;
	unsigned long old = READ_ONCE(*(unsigned long *)slot);
	bool cow = op == NACRE_LEAF_COW_REPLACE || op == NACRE_LEAF_COW_REPLACE_REUSE;

	BUG_ON(!nacre_mm_managed(mm) || !nacre_ptp_contains(slot));
	if (cow)
		BUG_ON(!pte_nacre(__pte(old)) || !PageNacre(pte_page(__pte(old))));
	nacre_claim_pin(page, op);
	ret = sbi_ecall(NACRE_SBI_REGISTER_EXT, 13, __pa(mm->pgd), __pa(slot),
			value, source, op, 0);
	if (ret.error) {
		panic("NACRE private claim protocol error=%ld root=%lx slot=%lx value=%lx source=%lx op=%lu",
		      ret.error, __pa(mm->pgd), __pa(slot), value, source, op);
	}
	if (nacre_claim_reuses(op)) {
		page->private = 0;
		nacre_clean_pool_release(1);
	}
	if (op == NACRE_LEAF_RO_SEAL || op == NACRE_LEAF_RO_SEAL_REUSE)
		page->private = NACRE_RO_CACHE_MAGIC;
	if (cow)
		nacre_private_released(old, ret.value);
	else
		BUG_ON(ret.value);
}

struct takeover {
	pte_t *slot;
	pte_t pte;
	unsigned long addr;
	struct page *page;
};

static bool resident_protnone(pte_t pte)
{
	/* Generic pte_protnone() is a NUMA-balancing stub in this non-NUMA config. */
	return (pte_val(pte) & (_PAGE_PRESENT | _PAGE_PROT_NONE)) == _PAGE_PROT_NONE;
}

/* Capture one candidate under its PTE lock, then allocate outside that lock. */
static int candidate(pte_t *slot, unsigned long addr, unsigned long end,
		     struct mm_walk *walk)
{
	struct takeover *t = walk->private;
	pte_t pte = ptep_get(slot);
	if (pte_none(pte) || pte_nacre(pte))
		return 0;
	if (!pte_present(pte) || (!pte_user(pte) && !resident_protnone(pte)) || pte_devmap(pte))
		return -EOPNOTSUPP;
	if (pte_special(pte) && !is_zero_pfn(pte_pfn(pte)))
		return -EOPNOTSUPP;
	*t = (struct takeover){ .slot = slot, .pte = pte, .addr = addr };
	if (!is_zero_pfn(pte_pfn(pte))) {
		t->page = pte_page(pte);
		get_page(t->page);
	}
	return 1;
}

static int take_vma(struct vm_area_struct *vma)
{
#ifdef NACRE_PROFILE
    NACRE_S_TIMER(take_vma_cyc, true);
    nacre_prof_add(&nacre_s_prof.take_vma_cnt, 1);
#endif
	const struct mm_walk_ops ops = { .pte_entry = candidate, .walk_lock = PGWALK_WRLOCK };
	struct mm_struct *mm = vma->vm_mm;
	unsigned long addr = vma->vm_start;
	int rc;
	if (anon_vma_prepare(vma))
		return -ENOMEM;
	while (addr < vma->vm_end) {
		struct takeover t = {0};
		struct folio *fresh = NULL, *old = NULL;
		spinlock_t *ptl;
		pte_t value;
		bool keep = false;
		rc = walk_page_range(mm, addr, vma->vm_end, &ops, &t);
		if (rc <= 0)
			return rc;
		if (t.page) {
			old = page_folio(t.page);
			folio_lock(old);
			keep = !folio_test_large(old) && folio_test_anon(old) &&
			       PageAnonExclusive(t.page) && folio_mapcount(old) == 1 &&
			       !folio_test_swapcache(old);
		}
		if (!keep) {
			fresh = vma_alloc_folio(GFP_HIGHUSER_MOVABLE, 0, vma, t.addr, false);
			if (!fresh || mem_cgroup_charge(fresh, mm, GFP_KERNEL)) {
				if (fresh) folio_put(fresh);
				if (old) { folio_unlock(old); put_page(t.page); }
				return -ENOMEM;
			}
		}
		ptl = pte_lockptr(mm, pmd_off(mm, t.addr));
		spin_lock(ptl);
		if (!pte_same(ptep_get(t.slot), t.pte)) {
			spin_unlock(ptl);
			if (fresh) folio_put(fresh);
			if (old) { folio_unlock(old); put_page(t.page); }
			continue;
		}
		value = t.pte;
		if (resident_protnone(value))
			value = pfn_pte(pte_pfn(value), PAGE_READ);
		if (keep) {
			nacre_private_claim(mm, t.slot, pte_val(value), 0, 0);
		} else {
			value = pfn_pte(folio_pfn(fresh), __pgprot(pte_val(value) & 0xff));
			__folio_mark_uptodate(fresh);
			folio_add_new_anon_rmap(fresh, vma, t.addr, RMAP_EXCLUSIVE);
			nacre_private_claim(mm, t.slot, pte_val(value),
					    old ? page_to_phys(t.page) : 0, old ? 2 : 1);
			folio_add_lru_vma(fresh, vma);
			if (old) {
				folio_remove_rmap_pte(old, t.page, vma);
				dec_mm_counter(mm, mm_counter(old));
				put_page(t.page);
			}
			inc_mm_counter(mm, MM_ANONPAGES);
		}
#ifdef NACRE_PROFILE
        nacre_prof_add(&nacre_s_prof.take_vma_pages, 1);
#endif
		/* Preserve resident PROT_NONE without exposing a normal-tag alias. */
		rc = 0;
		if (resident_protnone(t.pte)) {
			rc = nacre_protnone_reserve(mm, t.addr, t.addr + PAGE_SIZE);
			if (!rc) {
				value = pte_modify(ptep_get(t.slot),
						   __pgprot(pte_val(t.pte) & 0xff));
				set_pte_at(mm, t.addr, t.slot, value);
				nacre_protnone_finish(mm, t.addr, t.addr + PAGE_SIZE, false);
			}
		}
		spin_unlock(ptl);
		if (old) { folio_unlock(old); put_page(t.page); }
		if (rc)
			return rc;
		addr = t.addr + PAGE_SIZE;
	}
	return 0;
}

int nacre_private_prepare(struct mm_struct *mm)
{
	struct vm_area_struct *vma;
	VMA_ITERATOR(vmi, mm, 0);
	int rc = mmap_write_lock_killable(mm);
	if (rc)
		return rc;
	BUG_ON(mm->context.nacre_private);
	mm->context.nacre_private = 1;
	nacre_clean_pool_mm_get();
#ifdef NACRE_PROFILE
    nacre_prof_mm_acquire(mm);
#endif
	for_each_vma(vmi, vma) {
		if (vma->vm_start == NACRE_AGENT_VA_BASE || nacre_buffer_vma(vma))
			continue;
		if (nacre_vma_is_vdso_text(vma)) {
			/* Drop any old normal mapping through native rmap/RSS accounting. */
			zap_page_range_single(vma, vma->vm_start,
					      vma->vm_end - vma->vm_start, NULL);
			vm_flags_set(vma, VM_MIXEDMAP);
			rc = nacre_adopt_vdso_text(vma);
		} else if (nacre_vma_is_vvar_abi_data(vma)) {
			/* Re-fault public ABI pages with a record after PTE allocation. */
			zap_page_range_single(vma, vma->vm_start,
					      vma->vm_end - vma->vm_start, NULL);
			rc = 0;
		} else if (vma->vm_flags & (VM_SHARED | VM_MAYSHARE | VM_IO | VM_PFNMAP | VM_MIXEDMAP)) {
			rc = -EOPNOTSUPP;
		} else {
			vm_flags_set(vma, VM_NACRE_APP);
			rc = take_vma(vma);
		}
		if (rc)
			break;
	}
	mmap_write_unlock(mm);
	return rc;
}
