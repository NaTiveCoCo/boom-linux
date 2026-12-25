/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _ASM_RISCV_NACRE_PTP_H
#define _ASM_RISCV_NACRE_PTP_H

#include <linux/types.h>
#include <asm/page.h>

#define NACRE_PTP_FORK_BATCH 0x50
#define NACRE_PTP_ZAP_BATCH  0x51
#define NACRE_PTP_BATCH_MAX  64
#ifdef CONFIG_NACRE_SW_BASELINE
#define NACRE_SW_SHADOW_UPDATE 0x65
#define NACRE_SW_SHADOW_FORK_VA 0x66
unsigned long nacre_shadow_update(struct mm_struct *mm, unsigned long addr, unsigned long value);
void nacre_shadow_replace(struct mm_struct *mm, unsigned long addr,
			  unsigned long old, unsigned long value);
void nacre_shadow_fork(struct mm_struct *src, struct mm_struct *dst, unsigned long addr, unsigned long value);
#endif

struct nacre_ptp_fork_batch {
	unsigned long count;
	unsigned long entries_pte[NACRE_PTP_BATCH_MAX];
	unsigned short indices[NACRE_PTP_BATCH_MAX];
};

struct nacre_ptp_zap_batch {
	unsigned long count;
	unsigned short indices[NACRE_PTP_BATCH_MAX];
};

struct mm_struct;
struct ptdesc;
struct page;

#define NACRE_LEAF_KEEP 0
#define NACRE_LEAF_ZERO 1
#define NACRE_LEAF_COPY 2
/* Operation 3 was the retired eager fork copy. */
#define NACRE_LEAF_COW_REPLACE 4
#define NACRE_LEAF_SHARED_ZERO 5
void nacre_private_released(unsigned long old, unsigned long retired);
int nacre_private_prepare(struct mm_struct *mm);
int nacre_protnone_reserve(struct mm_struct *mm, unsigned long start, unsigned long end);
void nacre_protnone_finish(struct mm_struct *mm, unsigned long start,
			   unsigned long end, bool abort);
void nacre_private_claim(struct mm_struct *mm, unsigned long addr, void *slot, unsigned long value,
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
#ifdef CONFIG_NACRE_SW_BASELINE
	return false;
#else
	unsigned long addr, base = smp_load_acquire(&nacre_ptp_pool_base);

	if (likely(!base))
		return false;
	addr = __pa(ptr);
	return unlikely(addr >= base && addr < READ_ONCE(nacre_ptp_pool_end));
#endif
}
struct ptdesc *nacre_ptp_alloc(struct mm_struct *mm, unsigned int level);
void nacre_ptp_dtor(struct ptdesc *ptdesc, unsigned long pfn,
		    unsigned int level, const char *tag);
bool nacre_ptp_release(struct mm_struct *mm, struct ptdesc *ptdesc,
                        unsigned int level, bool installed);
bool nacre_ptp_populate(struct mm_struct *mm, void *slot, unsigned long pfn);
void nacre_ptp_unlink(struct mm_struct *mm, void *slot, unsigned long pfn);
void nacre_ptp_fork_begin(struct mm_struct *mm, void *l0);
void nacre_ptp_fork_flush(void);
void nacre_ptp_fork_end(void);
void nacre_ptp_fork_add(struct mm_struct *mm, unsigned long addr, void *slot,
			unsigned long value);
unsigned long nacre_ptp_zap_batch(struct mm_struct *mm, void *l0,
				 const unsigned short *indices, unsigned long count);
unsigned long nacre_ptp_update(void *slot, unsigned long value, unsigned long op);
#endif
