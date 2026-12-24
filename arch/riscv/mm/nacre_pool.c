// SPDX-License-Identifier: GPL-2.0-only
#include <linux/spinlock.h>
#include <linux/mm.h>
#include <linux/shrinker.h>
#include <linux/swap.h>
#include <linux/workqueue.h>
#include <asm/nacre_ptp.h>
#include <asm/nacre_registration.h>
#include <asm/sbi.h>

#define NACRE_CLEAN_POOL_MAX 4096UL

/* Firmware reads one contiguous snapshot, including on VMAP_STACK. */
unsigned long nacre_pfn_batch_pa(const unsigned long *pfns)
{
	static_assert(PAGE_SIZE % NACRE_PFN_BATCH_SIZE == 0);
	BUG_ON(!IS_ALIGNED((unsigned long)pfns, NACRE_PFN_BATCH_SIZE));
	if (is_vmalloc_addr(pfns))
		return PFN_PHYS(vmalloc_to_pfn(pfns)) + offset_in_page(pfns);
	return __pa(pfns);
}

static LIST_HEAD(nacre_clean_pool);
static unsigned long nacre_clean_pool_count, nacre_clean_pool_inflight;
static unsigned long private_mms;
static DEFINE_SPINLOCK(nacre_pool_lock);

void nacre_clean_pool_mm_get(void)
{
	unsigned long flags;

	spin_lock_irqsave(&nacre_pool_lock, flags);
	BUG_ON(private_mms == ULONG_MAX);
	private_mms++;
	spin_unlock_irqrestore(&nacre_pool_lock, flags);
}

unsigned long nacre_clean_pool_reserve(unsigned long count)
{
	unsigned long flags, used;

	spin_lock_irqsave(&nacre_pool_lock, flags);
	used = nacre_clean_pool_count + nacre_clean_pool_inflight;
	BUG_ON(!private_mms || used > NACRE_CLEAN_POOL_MAX);
	count = min(count, NACRE_CLEAN_POOL_MAX - used);
	nacre_clean_pool_inflight += count;
	spin_unlock_irqrestore(&nacre_pool_lock, flags);
	return count;
}

void nacre_clean_pool_release(unsigned long count)
{
	unsigned long flags;

	spin_lock_irqsave(&nacre_pool_lock, flags);
	BUG_ON(count > nacre_clean_pool_inflight);
	nacre_clean_pool_inflight -= count;
	spin_unlock_irqrestore(&nacre_pool_lock, flags);
}

static struct page *take_page(void)
{
	struct page *page;

	BUG_ON(!nacre_clean_pool_count || list_empty(&nacre_clean_pool));
	page = list_first_entry(&nacre_clean_pool, struct page, lru);
	BUG_ON(!PageNacre(page) || PageCompound(page) || page_count(page) != 1 ||
	       page->private != NACRE_CLEAN_POOL_MAGIC);
	list_del_init(&page->lru);
	nacre_clean_pool_count--;
	return page;
}

unsigned long nacre_clean_pool_avail(void)
{
	unsigned long flags, count;

	spin_lock_irqsave(&nacre_pool_lock, flags);
	count = nacre_clean_pool_count;
	spin_unlock_irqrestore(&nacre_pool_lock, flags);
	return count;
}

struct folio *nacre_clean_pool_pop(void)
{
	unsigned long flags;
	struct folio *folio = NULL;

	if (!READ_ONCE(nacre_clean_pool_count))
		return NULL;
	spin_lock_irqsave(&nacre_pool_lock, flags);
	if (nacre_clean_pool_count) {
		/* Keep the reservation and magic through charge and fault retries.
		 * Only a successful claim consumes the reservation.
		 */
		folio = page_folio(take_page());
		nacre_clean_pool_inflight++;
	}
	spin_unlock_irqrestore(&nacre_pool_lock, flags);
	return folio;
}

static unsigned long nacre_clean_pool_drain(unsigned long limit)
{
	unsigned long flags, done = 0;

	BUG_ON(in_interrupt() || irqs_disabled());
	while (done < limit) {
		unsigned long drain_pfns[NACRE_PTP_BATCH_MAX] __aligned(NACRE_PFN_BATCH_SIZE);
		struct page *pages[NACRE_PTP_BATCH_MAX];
		unsigned long nr;
		struct sbiret ret;

		spin_lock_irqsave(&nacre_pool_lock, flags);
		nr = min3(limit - done, nacre_clean_pool_count, ARRAY_SIZE(drain_pfns));
		if (!nr) {
			spin_unlock_irqrestore(&nacre_pool_lock, flags);
			break;
		}
		for (unsigned long i = 0; i < nr; i++) {
			pages[i] = take_page();
			drain_pfns[i] = page_to_pfn(pages[i]);
		}
		nacre_clean_pool_inflight += nr;
		spin_unlock_irqrestore(&nacre_pool_lock, flags);
		ret = sbi_ecall(NACRE_SBI_REGISTER_EXT, NACRE_POOL_DRAIN,
				nacre_pfn_batch_pa(drain_pfns), nr, 0, 0, 0, 0);
		BUG_ON(ret.error || ret.value);
		for (unsigned long i = 0; i < nr; i++) {
			ClearPageNacre(pages[i]);
			pages[i]->private = 0;
		}
		nacre_clean_pool_release(nr);
		for (unsigned long i = 0; i < nr; i++)
			put_page(pages[i]);
		done += nr;
	}
	return done;
}

static void nacre_clean_pool_drain_all(void)
{
	might_sleep();
	lru_add_drain_all();
	nacre_clean_pool_drain(NACRE_CLEAN_POOL_MAX);
}

static bool pool_idle(void)
{
	unsigned long flags;
	bool idle;

	spin_lock_irqsave(&nacre_pool_lock, flags);
	idle = !private_mms;
	spin_unlock_irqrestore(&nacre_pool_lock, flags);
	return idle;
}

static void retry_ro_drain(struct work_struct *work);
static DECLARE_DELAYED_WORK(ro_idle_work, retry_ro_drain);

static void retry_ro_drain(struct work_struct *work)
{
	/* A gather or a temporary reference may outlive exit_mmap. */
	if (pool_idle() && !nacre_ro_cache_drain_all())
		schedule_delayed_work(&ro_idle_work, 1);
}

static void drain_idle(struct work_struct *work)
{
	if (pool_idle())
		nacre_clean_pool_drain_all();
}
static DECLARE_WORK(idle_work, drain_idle);

void nacre_clean_pool_mm_put(void)
{
	unsigned long flags;
	bool last;

	spin_lock_irqsave(&nacre_pool_lock, flags);
	BUG_ON(!private_mms);
	last = !--private_mms;
	spin_unlock_irqrestore(&nacre_pool_lock, flags);
	if (last) {
		nacre_clean_pool_drain_all();
		retry_ro_drain(NULL);
	}
}

void nacre_clean_pool_stash(struct page *page)
{
	unsigned long flags;

	spin_lock_irqsave(&nacre_pool_lock, flags);
	BUG_ON(!nacre_clean_pool_inflight || nacre_clean_pool_count >= NACRE_CLEAN_POOL_MAX);
	nacre_clean_pool_inflight--;
	list_add(&page->lru, &nacre_clean_pool);
	nacre_clean_pool_count++;
	/* A delayed final put can run in IRQ context after exit_mmap. */
	if (!private_mms)
		schedule_work(&idle_work);
	spin_unlock_irqrestore(&nacre_pool_lock, flags);
}

static unsigned long pool_count(struct shrinker *s, struct shrink_control *sc)
{
	return nacre_clean_pool_avail() ?: SHRINK_EMPTY;
}

static unsigned long pool_scan(struct shrinker *s, struct shrink_control *sc)
{
	return nacre_clean_pool_drain(sc->nr_to_scan);
}

static int __init pool_init(void)
{
	struct shrinker *s = shrinker_alloc(0, "nacre-clean");

	BUG_ON(!s);
	s->count_objects = pool_count;
	s->scan_objects = pool_scan;
	s->batch = NACRE_PTP_BATCH_MAX;
	shrinker_register(s);
	return 0;
}
late_initcall(pool_init);
