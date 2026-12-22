// SPDX-License-Identifier: GPL-2.0-only
#include <linux/spinlock.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/hashtable.h>
#include <linux/mm.h>
#include <linux/mount.h>
#include <linux/shrinker.h>
#include <linux/swap.h>
#include <linux/userfaultfd_k.h>
#include <asm/nacre_ptp.h>
#include <asm/nacre_registration.h>
#include <asm/sbi.h>

#define NACRE_RO_CACHE_MAX 4096UL

struct nacre_ro_entry {
	struct address_space *mapping;
	struct file *file;
	struct folio *src_folio;
	unsigned long ino;
	pgoff_t index;
	unsigned long src_pfn;
	struct page *dst_page;
	struct list_head lru;
	struct hlist_node hash;
};

static struct nacre_ro_entry entries[NACRE_RO_CACHE_MAX];
static DEFINE_HASHTABLE(ro_hash, 13);
static LIST_HEAD(ro_free);
static LIST_HEAD(ro_lru);
static unsigned long used, reserved;
static DEFINE_SPINLOCK(nacre_ro_cache_lock);

bool nacre_ro_cache_vma_eligible(struct vm_area_struct *vma)
{
	struct file *file = vma->vm_file;
	struct inode *inode;

	if (!file || !nacre_mm_private(vma->vm_mm))
		return false;
	inode = file_inode(file);
	return S_ISREG(inode->i_mode) && file->f_mapping &&
	       file->f_mapping->host == inode &&
	       !(vma->vm_flags & (VM_SHARED | VM_MAYSHARE | VM_WRITE | VM_LOCKED)) &&
	       !userfaultfd_armed(vma) && file->f_path.mnt &&
	       ((file->f_path.mnt->mnt_flags & MNT_READONLY) ||
		IS_RDONLY(inode)) &&
	       !inode_is_open_for_write(inode) &&
	       !mapping_writably_mapped(file->f_mapping);
}

static struct nacre_ro_entry *find_entry(struct address_space *mapping,
		pgoff_t index, unsigned long src_pfn)
{
	struct nacre_ro_entry *e;

	hash_for_each_possible(ro_hash, e, hash, src_pfn) {
		if (e->src_pfn == src_pfn && e->mapping == mapping &&
		    e->index == index && e->ino == mapping->host->i_ino)
			return e;
	}
	return NULL;
}

struct page *nacre_ro_cache_lookup(struct address_space *mapping,
		pgoff_t index, unsigned long src_pfn)
{
	struct nacre_ro_entry *e;
	struct page *dst = NULL;
	unsigned long flags;

	spin_lock_irqsave(&nacre_ro_cache_lock, flags);
	e = find_entry(mapping, index, src_pfn);
	if (e) {
		list_move(&e->lru, &ro_lru);
		dst = e->dst_page;
		BUG_ON(page_count(dst) < 2);
		get_page(dst);
	}
	spin_unlock_irqrestore(&nacre_ro_cache_lock, flags);
	return dst;
}

static unsigned long nacre_ro_cache_evict(unsigned long limit)
{
	unsigned long flags, done = 0;

	BUG_ON(in_interrupt() || irqs_disabled());
	while (done < limit) {
		unsigned long evict_pfns[NACRE_PTP_BATCH_MAX] __aligned(NACRE_PFN_BATCH_SIZE);
		LIST_HEAD(victims);
		struct nacre_ro_entry *e, *tmp;
		unsigned long nr = 0, batch = min(limit - done, ARRAY_SIZE(evict_pfns));
		struct sbiret ret;

		spin_lock_irqsave(&nacre_ro_cache_lock, flags);
		list_for_each_entry_safe_reverse(e, tmp, &ro_lru, lru) {
			struct page *page = e->dst_page;
			int refs = page_count(page);

			BUG_ON(refs < 2 || !PageNacre(page) ||
			       page->private != NACRE_RO_CACHE_MAGIC);
			if (!page_ref_freeze(page, 2))
				continue;
			BUG_ON(folio_mapped(page_folio(page)));
			evict_pfns[nr++] = page_to_pfn(page);
			hash_del(&e->hash);
			list_move(&e->lru, &victims);
			if (nr == batch)
				break;
		}
		spin_unlock_irqrestore(&nacre_ro_cache_lock, flags);
		if (!nr)
			break;
		ret = sbi_ecall(NACRE_SBI_REGISTER_EXT, NACRE_RO_CACHE_EVICT,
				nacre_pfn_batch_pa(evict_pfns), nr, 0, 0, 0, 0);
		BUG_ON(ret.error || ret.value);
		list_for_each_entry(e, &victims, lru) {
			struct page *page = e->dst_page;

			ClearPageNacre(page);
			page->private = 0;
			page_ref_unfreeze(page, 2);
			put_page(page); /* M protection */
			put_page(page); /* cache */
			folio_put(e->src_folio);
			allow_write_access(e->file);
			fput(e->file);
		}
		spin_lock_irqsave(&nacre_ro_cache_lock, flags);
		BUG_ON(nr > used);
		list_splice(&victims, &ro_free);
		used -= nr;
		spin_unlock_irqrestore(&nacre_ro_cache_lock, flags);
		done += nr;
		if (nr < batch)
			break;
	}
	return done;
}

bool nacre_ro_cache_reserve_slot(struct file *file)
{
	unsigned long flags;

	/* Deny all writers/truncate across all mounts and pin file+mount lifetime. */
	if (deny_write_access(file))
		return false;
	if (mapping_writably_mapped(file->f_mapping)) {
		allow_write_access(file);
		return false;
	}
	do {
		spin_lock_irqsave(&nacre_ro_cache_lock, flags);
		BUG_ON(used + reserved > NACRE_RO_CACHE_MAX);
		if (used + reserved < NACRE_RO_CACHE_MAX) {
			reserved++;
			spin_unlock_irqrestore(&nacre_ro_cache_lock, flags);
			get_file(file);
			return true;
		}
		spin_unlock_irqrestore(&nacre_ro_cache_lock, flags);
	} while (nacre_ro_cache_evict(1));
	allow_write_access(file);
	return false;
}

void nacre_ro_cache_cancel(struct file *file)
{
	unsigned long flags;

	spin_lock_irqsave(&nacre_ro_cache_lock, flags);
	BUG_ON(!reserved);
	reserved--;
	spin_unlock_irqrestore(&nacre_ro_cache_lock, flags);
	allow_write_access(file);
	fput(file);
}

void nacre_ro_cache_insert(struct file *file, pgoff_t index,
		struct page *src, struct page *dst)
{
	struct address_space *mapping = file->f_mapping;
	struct folio *src_folio = page_folio(src);
	unsigned long src_pfn = page_to_pfn(src);
	struct nacre_ro_entry *e;
	unsigned long flags;

	BUG_ON(!folio_test_locked(src_folio) || file_inode(file) != mapping->host);
	folio_get(src_folio);
	spin_lock_irqsave(&nacre_ro_cache_lock, flags);
	BUG_ON(!reserved || list_empty(&ro_free) || page_count(dst) < 3 ||
	       !PageNacre(dst) || dst->private != NACRE_RO_CACHE_MAGIC);
	e = list_first_entry(&ro_free, struct nacre_ro_entry, lru);
	e->mapping = mapping;
	e->file = file;
	e->src_folio = src_folio;
	e->ino = mapping->host->i_ino;
	e->index = index;
	e->src_pfn = src_pfn;
	e->dst_page = dst;
	list_move(&e->lru, &ro_lru);
	hash_add(ro_hash, &e->hash, src_pfn);
	reserved--;
	used++;
	spin_unlock_irqrestore(&nacre_ro_cache_lock, flags);
}

bool nacre_ro_cache_drain_all(void)
{
	unsigned long flags;
	bool empty;

	might_sleep();
	lru_add_drain_all();
	nacre_ro_cache_evict(NACRE_RO_CACHE_MAX);
	spin_lock_irqsave(&nacre_ro_cache_lock, flags);
	empty = !used && !reserved;
	spin_unlock_irqrestore(&nacre_ro_cache_lock, flags);
	return empty;
}

static unsigned long ro_count(struct shrinker *s, struct shrink_control *sc)
{
	struct nacre_ro_entry *e;
	unsigned long flags, evictable = 0;

	spin_lock_irqsave(&nacre_ro_cache_lock, flags);
	list_for_each_entry(e, &ro_lru, lru) {
		if (page_count(e->dst_page) == 2)
			evictable++;
	}
	spin_unlock_irqrestore(&nacre_ro_cache_lock, flags);
	return evictable ?: SHRINK_EMPTY;
}

static unsigned long ro_scan(struct shrinker *s, struct shrink_control *sc)
{
	if (!(sc->gfp_mask & __GFP_FS))
		return SHRINK_STOP;
	return nacre_ro_cache_evict(sc->nr_to_scan) ?: SHRINK_STOP;
}

static int __init nacre_ro_cache_init(void)
{
	struct shrinker *s = shrinker_alloc(0, "nacre-ro");

	BUG_ON(!s);
	for (unsigned long i = 0; i < ARRAY_SIZE(entries); i++)
		list_add(&entries[i].lru, &ro_free);
	s->count_objects = ro_count;
	s->scan_objects = ro_scan;
	s->batch = NACRE_PTP_BATCH_MAX;
	shrinker_register(s);
	return 0;
}
late_initcall(nacre_ro_cache_init);
