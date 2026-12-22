// SPDX-License-Identifier: GPL-2.0-only
#include <linux/mm.h>
#include <linux/highmem.h>
#include <linux/mman.h>
#include <linux/slab.h>
#include <linux/moduleparam.h>
#include <linux/mutex.h>
#include <linux/sched.h>
#include <linux/ptrace.h>
#include <asm/nacre_registration.h>
#include <asm/sbi.h>
#include <asm/nacre.h>
#include <asm/vdso.h>

/* Reserve scalar I/O's original page offset in addition to a one-MiB payload.
 * Only the first page is claimed at exec/fork; growth remains demand driven. */
static unsigned long buffer_pages = 257;
module_param_named(nacre_buffer_pages, buffer_pages, ulong, 0400);

struct buffer_pool {
    struct list_head link, free;
    unsigned long cid, users;
};
struct nacre_buffer {
    struct buffer_pool *pool;
    unsigned long count;
    struct page **pages;
};
static LIST_HEAD(pools);
static DEFINE_MUTEX(pool_lock);

static struct buffer_pool *pool_get(unsigned long cid)
{
    struct buffer_pool *pool;
    mutex_lock(&pool_lock);
    list_for_each_entry(pool, &pools, link)
        if (pool->cid == cid) goto found;
    pool = kzalloc(sizeof(*pool), GFP_KERNEL);
    if (!pool) { mutex_unlock(&pool_lock); return NULL; }
    pool->cid = cid;
    INIT_LIST_HEAD(&pool->free);
    list_add(&pool->link, &pools);
found:
    pool->users++;
    mutex_unlock(&pool_lock);
    return pool;
}

static void buffer_close(struct vm_area_struct *vma)
{
    struct nacre_buffer *buffer = vma->vm_private_data;
    struct buffer_pool *pool;
    struct page *page, *next;

    if (!buffer) return;
    pool = buffer->pool;
    /* Native unmap has revoked all PTEs before close returns the lease. */
    mutex_lock(&pool_lock);
    for (unsigned long i = 0; i < buffer->count; i++) {
        page = buffer->pages[i];
        BUG_ON(folio_mapcount(page_folio(page)));
        list_add(&page->lru, &pool->free);
    }
    BUG_ON(!pool->users);
    if (!--pool->users) {
        list_for_each_entry_safe(page, next, &pool->free, lru) {
            list_del(&page->lru);
            __free_page(page);
        }
        list_del(&pool->link);
        kfree(pool);
    }
    mutex_unlock(&pool_lock);
    kfree(buffer->pages);
    kfree(buffer);
}

static void buffer_open(struct vm_area_struct *vma)
{
    struct nacre_buffer *parent = vma->vm_private_data;
    struct nacre_buffer *buffer;

    BUG_ON(vma->vm_mm == current->mm);
    /* ->open cannot return an error. Leave NULL for fork preparation. */
    vma->vm_private_data = NULL;
    if (!parent) return;
    buffer = kzalloc(sizeof(*buffer), GFP_KERNEL);
    if (!buffer) return;
    buffer->pool = pool_get(parent->pool->cid);
    if (!buffer->pool) {
        kfree(buffer);
        return;
    }
    vma->vm_private_data = buffer;
}

static int buffer_split(struct vm_area_struct *vma, unsigned long address)
{
    return -EINVAL;
}
static int buffer_mremap(struct vm_area_struct *vma) { return -EINVAL; }
static vm_fault_t buffer_fault(struct vm_fault *vmf) { return VM_FAULT_SIGBUS; }
static const struct vm_operations_struct buffer_ops = {
    .open = buffer_open, .close = buffer_close, .may_split = buffer_split,
    .mremap = buffer_mremap, .fault = buffer_fault,
};

bool nacre_buffer_vma(const struct vm_area_struct *vma)
{
    return vma->vm_ops == &buffer_ops;
}

unsigned long nacre_buffer_capacity(const struct vm_area_struct *vma)
{
    const struct nacre_buffer *buffer = vma->vm_private_data;
    BUG_ON(!nacre_buffer_vma(vma));
    return buffer ? buffer->count * PAGE_SIZE : 0;
}

/* Caller holds mmap_write_lock. Pool ownership keeps every mapped page resident. */
static void buffer_claim(struct vm_area_struct *vma, unsigned long count, bool defer_map)
{
    struct nacre_buffer *buffer = vma->vm_private_data;
    if (!buffer) return;
    BUG_ON(count < buffer->count);
    struct page **pages = krealloc_array(buffer->pages, count, sizeof(*pages), GFP_KERNEL);
    if (!pages) return;
    buffer->pages = pages;
    while (buffer->count < count) {
        struct page *page = NULL;
        mutex_lock(&pool_lock);
        if (!list_empty(&buffer->pool->free)) {
            page = list_first_entry(&buffer->pool->free, struct page, lru);
            list_del_init(&page->lru);
        }
        mutex_unlock(&pool_lock);
        if (!page) page = alloc_page(GFP_KERNEL);
        if (!page) break;
        clear_highpage(page);
        if (!defer_map &&
            vm_insert_page(vma, vma->vm_start + buffer->count * PAGE_SIZE, page)) {
            __free_page(page);
            break;
        }
        buffer->pages[buffer->count++] = page;
    }
}

/* Removing one complete lease needs no VMA splits, but the maple tree
 * can still need memory. Never expose an abandoned reservation.
 */
static void buffer_unmap_locked(struct mm_struct *mm, unsigned long base,
                                unsigned long size)
{
    int rc;

    mmap_assert_write_locked(mm);
    while ((rc = do_munmap(mm, base, size, NULL)) == -ENOMEM)
        schedule_timeout_uninterruptible(1);
    BUG_ON(rc);
}

/* Return the new lease with mmap_lock held until commit or abort. */
static struct vm_area_struct *buffer_prepare(bool thread)
{
    struct mm_struct *mm = current->mm;
    struct vm_area_struct *vma;
    struct nacre_buffer *buffer;
    unsigned long base, size, populate;
    if (!buffer_pages || buffer_pages > 4096) return ERR_PTR(-EINVAL);
    size = buffer_pages * PAGE_SIZE;
    /* VM_SPECIAL must be present before mmap_region considers merging with
     * adjacent anonymous mappings; installing vm_ops afterwards is too late. */
    mmap_write_lock(mm);
    base = do_mmap(NULL, 0, size, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS,
                   VM_DONTEXPAND | VM_DONTDUMP | VM_WIPEONFORK | VM_MIXEDMAP,
                   0, &populate, NULL);
    if (IS_ERR_VALUE(base)) {
        mmap_write_unlock(mm);
        return ERR_PTR(base);
    }
    BUG_ON(populate);
    buffer = kzalloc(sizeof(*buffer), GFP_KERNEL);
    if (!buffer) goto unmap;
    buffer->pool = pool_get(mm->context.nacre_cid);
    if (!buffer->pool) {
        kfree(buffer);
        goto unmap;
    }
    vma = find_vma(mm, base);
    BUG_ON(!vma || vma->vm_start != base || vma->vm_end != base + size || vma->vm_ops);
    vma->vm_page_prot = PAGE_SHARED;
    vma->vm_ops = &buffer_ops;
    vma->vm_private_data = buffer;
    buffer_claim(vma, 1, thread);
    if (!buffer->count) goto unmap;
    return vma;
unmap:
    buffer_unmap_locked(mm, base, size);
    mmap_write_unlock(mm);
    return ERR_PTR(-ENOMEM);
}

int nacre_buffer_prepare(unsigned long *address, unsigned long *capacity)
{
    struct vm_area_struct *vma = buffer_prepare(false);

    if (IS_ERR(vma)) return PTR_ERR(vma);
    *address = vma->vm_start;
    current->thread.nacre_buffer = *address;
    *capacity = nacre_buffer_capacity(vma);
    mmap_write_unlock(current->mm);
    return 0;
}

void nacre_buffer_thread_abort(struct vm_area_struct *vma)
{
    struct mm_struct *mm = vma->vm_mm;

    buffer_unmap_locked(mm, vma->vm_start, vma->vm_end - vma->vm_start);
    mmap_write_unlock(mm);
}

/* M requires ADMIT before leaf insertion and cannot RELEASE an unsealed
 * task. Allocate the entire page-table path before taking tasklist_lock.
 */
struct vm_area_struct *nacre_buffer_thread_prepare(void)
{
    struct vm_area_struct *vma = buffer_prepare(true);
    spinlock_t *ptl;
    pte_t *pte;
    int rc = -ENOMEM;

    if (IS_ERR(vma)) return vma;
    pte = get_locked_pte(vma->vm_mm, vma->vm_start, &ptl);
    if (pte) {
        rc = pte_none(ptep_get(pte)) ? 0 : -EBUSY;
        pte_unmap_unlock(pte, ptl);
        if (!rc) return vma;
    }
    nacre_buffer_thread_abort(vma);
    return ERR_PTR(rc);
}

/* Last fallible fork step. The write lock pins the empty PTE and the
 * dedicated VMA, so insertion after ADMIT needs no allocation.
 */
int nacre_buffer_thread_admit(struct vm_area_struct *vma, pid_t tid)
{
    struct nacre_buffer *buffer = vma->vm_private_data;
    pid_t parent = task_pid_vnr(current);
    struct sbiret ret, abort_ret;
    int rc;

    mmap_assert_write_locked(vma->vm_mm);
    if (!buffer) return -ENOMEM;
    if (tid <= 0 || !vma->vm_start || buffer->count != 1) return -EINVAL;
    ret = sbi_ecall(NACRE_SBI_REGISTER_EXT, NACRE_THREAD_ADMIT,
                    vma->vm_start, vma->vm_end - vma->vm_start, tid, parent, 0, 0);
    if (ret.error) return ret.error == SBI_ERR_NO_SHMEM ? -ENOMEM : -EACCES;

    rc = vm_insert_page(vma, vma->vm_start, buffer->pages[0]);
    if (rc) goto abort;
    ret = sbi_ecall(NACRE_SBI_REGISTER_EXT, NACRE_THREAD_SEAL,
                    tid, parent, 0, 0, 0, 0);
    if (!ret.error) return 0;
    rc = ret.error == SBI_ERR_NO_SHMEM ? -ENOMEM : -EACCES;
abort:
    /* Unlink the child before copy_process() drops tasklist_lock and unmaps. */
    abort_ret = sbi_ecall(NACRE_SBI_REGISTER_EXT, NACRE_THREAD_ABORT,
                          tid, parent, 0, 0, 0, 0);
    BUG_ON(abort_ret.error);
    return rc;
}

/* The M task is already revoked; siblings retain their own VMA leases. */
void nacre_buffer_release_locked(void)
{
    struct mm_struct *mm = current->mm;
    unsigned long address = current->thread.nacre_buffer, size;
    mmap_assert_write_locked(mm);
    BUG_ON(!address);
    struct vm_area_struct *vma = find_vma(mm, address);
    BUG_ON(!vma || vma->vm_start != address || !nacre_buffer_vma(vma));
    size = vma->vm_end - address;
    buffer_unmap_locked(mm, address, size);
    current->thread.nacre_buffer = 0;
    BUG_ON(sbi_ecall(NACRE_SBI_REGISTER_EXT, NACRE_TASK_DETACH,
                     task_pid_vnr(current), 0, 0, 0, 0, 0).error);
}

void nacre_buffer_release(void)
{
    /* Exit must finish revoking the lease even when exit_group has queued
     * a fatal signal. vm_munmap() takes a killable lock and can return EINTR. */
    mmap_write_lock(current->mm);
    nacre_buffer_release_locked();
    mmap_write_unlock(current->mm);
}

int nacre_bind_initial(unsigned long buffer, unsigned long capacity)
{
    struct mm_struct *mm = current->mm;
    struct sbiret ret;
    void *snapshot;
    /* Kernel stacks may be vmalloc-backed; only this copy has a direct-map PA. */
    snapshot = kmemdup(current_pt_regs(), 33 * sizeof(unsigned long), GFP_KERNEL);
    if (!snapshot) return -ENOMEM;
    ret = sbi_ecall(NACRE_SBI_REGISTER_EXT, 19, __pa(snapshot),
                    buffer, capacity, task_pid_vnr(current), (unsigned long)VDSO_SYMBOL(mm->context.vdso, rt_sigreturn), buffer_pages * PAGE_SIZE);
    kfree(snapshot);
    return ret.error ? (ret.error == SBI_ERR_NO_SHMEM ? -ENOMEM : -EACCES) : 0;
}

int nacre_buffer_fork_prepare(struct mm_struct *mm, unsigned long *address, unsigned long *capacity)
{
    struct vm_area_struct *vma;
    VMA_ITERATOR(vmi, mm, 0);
    int rc = -EINVAL;
    mmap_write_lock(mm);
    for_each_vma(vmi, vma) {
        if (!nacre_buffer_vma(vma)) continue;
        struct nacre_buffer *buffer = vma->vm_private_data;
        if (!buffer) {
            rc = -ENOMEM;
            break;
        }
        /* Claim only the first buffer, but check all inherited VMAs. */
        if (!rc) continue;
        BUG_ON(buffer->count || buffer->pool->cid != mm->context.nacre_cid);
        buffer_claim(vma, 1, false);
        *address = vma->vm_start;
        *capacity = nacre_buffer_capacity(vma);
        rc = *capacity ? 0 : -ENOMEM;
        if (rc) break;
    }
    mmap_write_unlock(mm);
    return rc;
}

long nacre_buffer_grow(unsigned long capacity)
{
    struct mm_struct *mm = current->mm;
    unsigned long address = current->thread.nacre_buffer;
    long result = -EINVAL;
    mmap_write_lock(mm);
    struct vm_area_struct *vma = find_vma(mm, address);
    BUG_ON(!address || !vma || vma->vm_start != address || !nacre_buffer_vma(vma));
    if (capacity && !(capacity & ~PAGE_MASK) && capacity <= vma->vm_end - address) {
        buffer_claim(vma, capacity / PAGE_SIZE, false);
        result = nacre_buffer_capacity(vma);
    }
    mmap_write_unlock(mm);
    return result;
}
