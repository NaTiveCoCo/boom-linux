/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _ASM_RISCV_NACRE_PTP_H
#define _ASM_RISCV_NACRE_PTP_H

#include <linux/types.h>
#include <asm/page.h>

#define NACRE_PTP_FORK_BATCH 0x50
#define NACRE_PTP_ZAP_BATCH  0x51
#define NACRE_PTP_UPDATE_BATCH 0x59
#define NACRE_RO_CACHE_EVICT 0x58
#define NACRE_POOL_DRAIN     0x56
#define NACRE_PTP_BATCH_MAX  64

#define NACRE_PFN_BATCH_SIZE (NACRE_PTP_BATCH_MAX * sizeof(unsigned long))
unsigned long nacre_pfn_batch_pa(const unsigned long *pfns);

#define NACRE_LEAF_CLAIM_BATCH 0x57

struct nacre_ptp_claim_entry {
	unsigned short index;
	unsigned short op;
	unsigned int pad;
	unsigned long value;
	unsigned long source;
};

struct nacre_ptp_claim_batch {
	unsigned long count;
	struct nacre_ptp_claim_entry entries[NACRE_PTP_BATCH_MAX];
};
_Static_assert(sizeof(struct nacre_ptp_claim_batch) <= 4096, "claim batch exceeds page");

struct nacre_ptp_fork_batch {
	unsigned long count;
	unsigned long wrprotect_mask;
	unsigned long entries_pte[NACRE_PTP_BATCH_MAX];
	unsigned short indices[NACRE_PTP_BATCH_MAX];
};

struct nacre_ptp_update_batch {
	unsigned long count;
	unsigned long entries_pte[NACRE_PTP_BATCH_MAX];
	unsigned short indices[NACRE_PTP_BATCH_MAX];
};
_Static_assert(sizeof(struct nacre_ptp_update_batch) <= 4096, "update batch exceeds page");

struct nacre_ptp_zap_batch {
	unsigned long count;
	unsigned long pool_budget;
	unsigned long pooled_mask;
	unsigned short indices[NACRE_PTP_BATCH_MAX];
};

struct mm_struct;
struct mmu_gather;
struct ptdesc;
struct page;

#define NACRE_LEAF_KEEP 0
#define NACRE_LEAF_ZERO 1
#define NACRE_LEAF_COPY 2
/* Operation 3 was the retired eager fork copy. */
#define NACRE_LEAF_COW_REPLACE 4
#define NACRE_LEAF_SHARED_ZERO 5
#define NACRE_LEAF_REUSE_CLEAN 7
#define NACRE_LEAF_COPY_REUSE 8
#define NACRE_LEAF_RO_SEAL 9
#define NACRE_LEAF_RO_SEAL_REUSE 10
#define NACRE_LEAF_RO_MAP 11
#define NACRE_LEAF_COW_REPLACE_REUSE 12

#define NACRE_RO_CACHE_MAGIC 0x4e4143524f434845UL
struct vm_area_struct;
struct address_space;
struct file;
bool nacre_ro_cache_vma_eligible(struct vm_area_struct *vma);
struct page *nacre_ro_cache_lookup(struct address_space *mapping,
		pgoff_t index, unsigned long src_pfn);
bool nacre_ro_cache_reserve_slot(struct file *file);
void nacre_ro_cache_cancel(struct file *file);
void nacre_ro_cache_insert(struct file *file, pgoff_t index,
		struct page *src, struct page *dst);
bool nacre_ro_cache_drain_all(void);

#define NACRE_CLEAN_POOL_MAGIC 0x4e414352504f4f4cUL
void nacre_clean_pool_mm_get(void);
void nacre_clean_pool_mm_put(void);
unsigned long nacre_clean_pool_reserve(unsigned long count);
void nacre_clean_pool_release(unsigned long count);
void nacre_clean_pool_stash(struct page *page);
unsigned long nacre_clean_pool_avail(void);
struct folio *nacre_clean_pool_pop(void);

void nacre_private_released(unsigned long old, unsigned long retired);
int nacre_private_prepare(struct mm_struct *mm);
int nacre_protnone_reserve(struct mm_struct *mm, unsigned long start, unsigned long end);
void nacre_protnone_finish(struct mm_struct *mm, unsigned long start,
			   unsigned long end, bool abort);
int nacre_prefault_anon_batch(struct mm_struct *mm, unsigned long address,
			      unsigned long permissions, unsigned long max_pages);
void nacre_private_claim_batch(struct mm_struct *mm, pte_t *l0_base,
		struct page **pages, const unsigned short *indices,
		const unsigned short *ops, const unsigned long *values,
		const unsigned long *sources, unsigned long count);
void nacre_private_claim(struct mm_struct *mm, void *slot, unsigned long value,
                         unsigned long source, unsigned long op);

bool nacre_mm_private(struct mm_struct *mm);
bool nacre_mm_managed(struct mm_struct *mm);
int nacre_mm_init(struct mm_struct *mm, bool fork);
void nacre_mm_discard(struct mm_struct *mm);
void nacre_root_retire(struct mm_struct *mm);
unsigned long nacre_root_entry(struct mm_struct *mm, unsigned long addr);
bool nacre_agent_slot(struct mm_struct *mm, unsigned long addr);
extern unsigned long nacre_ptp_pool_base, nacre_ptp_pool_end;

/* M still validates ownership and lifecycle on the service path. */
static __always_inline bool nacre_ptp_contains(const void *ptr)
{
	unsigned long addr, base = smp_load_acquire(&nacre_ptp_pool_base);

	if (likely(!base))
		return false;
	addr = __pa(ptr);
	return unlikely(addr >= base && addr < READ_ONCE(nacre_ptp_pool_end));
}
struct ptdesc *nacre_ptp_alloc(struct mm_struct *mm, unsigned int level);
void nacre_ptp_dtor(struct ptdesc *ptdesc, unsigned long pfn,
		    unsigned int level, const char *tag);
bool nacre_ptp_cancel(struct mm_struct *mm, struct ptdesc *ptdesc, unsigned int level);
bool nacre_ptp_release_tlb(struct mmu_gather *tlb, struct ptdesc *ptdesc,
			   unsigned int level);
void nacre_ptp_flush_tlb(struct mmu_gather *tlb);
bool nacre_ptp_populate(struct mm_struct *mm, void *slot, unsigned long pfn);
void nacre_ptp_unlink(struct mm_struct *mm, void *slot, unsigned long pfn);
void nacre_ptp_fork_begin(struct mm_struct *mm, void *l0);
void nacre_ptp_fork_flush(void);
void nacre_ptp_fork_end(void);
void nacre_ptp_fork_add(struct mm_struct *mm, unsigned long addr, void *slot,
			unsigned long value, bool wrprotect);
unsigned long nacre_ptp_zap_batch(struct mm_struct *mm, void *l0,
				 const unsigned short *indices, unsigned long count,
				 unsigned long budget, unsigned long *pooled);
void nacre_ptp_update_batch(struct mm_struct *mm, void *l0,
			    const unsigned short *indices, const unsigned long *values,
			    unsigned long count);
unsigned long nacre_ptp_update(void *slot, unsigned long value, unsigned long op);
#endif
