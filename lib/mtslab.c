/*
 * Imagine we have a page of pointers to data pages. Head of this page and data page look like this:
 *  Head of page containing pointers to data pages (metapage)
 *  - index in mother metapage
 *  - pointer to motherpage
 *  - number of allocated pages
 *  - level - 0 if children are datapages, root has the greatest number
 *  - active_threads - number of threads freeing from children plus number of allocating threads outside rcu.
 *  - bitefield full_or_owned - bit set for each page, which is owned by a thread or is full of data.
 *    At level 0, you are NOT ALLOWED TO EVEN TOUCH ITS POINTER unless it is yours OR you have
 *    to free data from it.
 *  - bitefield exists - bit set for each page which is fully set and working. Again, you can change
 *    this bit if and only if you managed to set the full_or_owned bit in the first place.
 *  - the actual pointers to the pages
 *  - full_heads - used to determine if we can still allocate its heads - increased before
 *    any attempt to grab a data head, decreased if attempt unsuccesful or if a datapage is deleted.
 *  - heads_count - used to determine if we can free this head - increase when new data head
 *    is allocated, decrease when a head is freed
 * 
 *  Head of page containing the data (datapage)
 *  - num_full - number of allocated items.
 *  - index in metapage
 *  - pointer to metapage
 *  - last_abandoned flag - double flag guarding races between allocating thread and freeing thread.
 *    Last is set if freeing thread freed was the last who made change (nothing allocated since last free).
 *    Allocating thread can not leave page, if last is set.
 *    Leaved is set if full_or_owned is needed to unset when freeing next time. (Allocating thread left.)
 *  - used_bits bitfield - keep track of allocated chunks of memory
 *
 * Rules:
 * 1) Never access a datapage, if you are not freeing its items or managed to set its full_or_owned.
 * 2) Before you touch a metapage in the tree and the whole time you access it, you have to make sure that
 *    at least one statement is true:
 *    a) you are in rcu lock
 *    b) your page or one of its children pages have num_full > 0 and can't reach num_full == 0
 *    c) active_threads > 0 and can't reach 0
 * 
 * Datapages
 * =========
 * How this works:
 * (Still not explaining moving in the tree of pages, there will be separate section.)
 * 
 * Grabing a partialy filled abandoned head
 * 0) We keep heads_count increase in the level 0 metapage.
 * 1) Find a head with bit exists set, full_or_owned unset. If there is no such bit, look for different metapage.
 * 2) Set bit full_or_owned. This must be done atomicaly and checked we won the race.
 *    - If we lost, go back to 1)
 * 3) Set last_abandoned to 0x00.
 * 4) Start allocating, head is yours! (decrease heads_count in meta page, as written in Looking for a datapage 7))
 * 
 * Allocating new data page from meta page:
 * 0) We keep heads_count increase in the level 0 metapage.
 * 0) Check there are no partialy empty abandoned heads (bit exists set, full_or_owned unset).
 * 1) Find a place with bit full_or_owned unset and bit exists unset. IF exists IS UNSET AND full_or_owned SET,
 *    DO NOT TOUCH IT.
 * 2) Set bit full_or_owned. This must be done atomicaly and checked we won the race. If we lost, go back to 0)
 *    - If we succed to set full_or_owned and found out that exists has been already set, it means we own
 *      a partially filled head, no need to allocate it. Just set last_abandoned to 0x00, and start allocating.
 * 3) We own the space now and nobody should be waiting for us. Allocate the page, set its bitefield,
 *    set its last_abandoned to 0x00, and set exists bit.
 * 4) Start allocating.
 * 
 *  
 * Bubbling full_or_owned bits
 * When we allocate and hit maximum pages in level 0 metapage or if we free and make first partial head in level 0
 * meta page, we need to recursively flip the full_or_owned bit in metapages above us. This is how it is done:
 * 0) we updated num_full of a metapage from maximum - 1 to maximum or from maximum to maximum - 1
 *    - at this point, we are the reason heads_count in the meta page can not reach 0.
 * 1) If the new value of num_full == maximum, we want the bit in mother to be 1, else 1
 * 2) Set/unset the bit in mother datapage unconditionally to our desired value
 * 3) read the old value of the full_or_own bit. If we did not make a change, we return.
 * 4) update num_full in mother - if we set 1, incresade by 1, if se set 0, decrease by 1
 * 5) If we updated the num_full from maximum - 1 to maximum or from maximum to maximum - 1,
 *    go recursively to higher level.
 * 6) Check the num_full in child we went from once again - if we set full_or_own to 1, is the num_full still at maximum?
 *    if we set full_or_own to 0, is still num_full < maximum?
 *    -> yes - return
 *    -> no - go back to 2)
 * 
 * 
 * Allocating from owned head
 * 1) Check if num_full is already at the maximum number of items.
 *    If yes:
 *    - Atomic exchange on last_abandoned - 0x00 -> 0x01 (first bit means we do not expect free was the last operation
 *      on the head, second - we want next freeing thread to unset full_or_owned)
 *    - If we succeed, the head is no longer ours and we are not allowed to use the pointer to the head, Find an other.
 *    - If last (the first bit) was set, continue to 2)
 * 2) Set last_abandoned to 0x00. (Bit last says the last operation was free. We are the only thread actually reading the value
 *    of last. Abandoned can not be set. (Only we can set it and we did not do that.))
 * 3) Increase the num_full.
 * 4) Go through used_bits, set a bit, return pointer (normal allocation)
 * 
 * 
 * Free an item
 * 1) Unset corresponding bit in used_bits.
 * 2) In last_abandoned set last and unset abandoned (0x10), remember old last_abandoned value
 * 3) If abandoned was set
 *    - assert full_or_owned, unset it.
 *    - decrease num_full in mother datapage
 *      - if num_full was at its maximum, bubble full_or_owed bit upwards
 * 4) Increase active_threads in mother meta page
 * 5) Decrease num_full. Once we do it, we lose rights to the data page and keep only active_threads to mother data page.
 * 6) If num_full was > 1, decrease active_threads in mother meta page, return.
 * 7) Try to set full_or_owned. If it was already taken, decrease active_threads in mother meta page, return.
 *    (Someone is allocating from the head or someone is already freeing the head.)
 * 8) If exist unset, someone already freed the page. Unset full_or_owned, decrease active_threads
 *    in mother meta page, return. (We keep active_threads in level 0 meta page, not in the data page. Meta page can not
 *    be freed, data page can since we dropped num_full. If meta page needs to be freed, the last thread )
 * 9) Refresh pointer to the page. (It would be NULL is we skip 8).)
 * 10) Check the num_full (of the refreshed page) is 0.
 *    - If num_full > 0: Increase num_full, unset full_or_owned. Then we are in the exact same situation as at 4). Start
 *      from there again. (We can not just leave the page - what if someone decrease the num_full to 0 and found us
 *      keeping the full_or_owned?)
 * 10) No one can get the page, no one can increase num_full, no one can free from it.
 * 11) Set exists to 0.
 * 12) Actually free the page
 * 13) Unset full_or_owned
 * 10) We need to decrease the number of heads_count in mother page -> to be continued in next section - Free a metapage
 * 
 * 
 * Why does this work?
 * Picking page x Picking page
 * - only one thread can set the full_or_owned bit. That thread wins the page / place to store the page.
 * 
 * Picking page x Allocating
 * - can never race, because only one of them set full_or_owned.
 * 
 * Picking page x Free
 * Actual free can be done only after full_or_owned is set. If free wins, page is freed, if picking wins, it can allocate.
 * 
 * Allocating x Free
 * Allocating thread keeps full_or_owned - the page can not be freed when allocating.
 * 
 * Allocating thread can never leave a page, which is not full or being freed. First thread, which frees an item
 * from abandoned page, unsets full_or_owned.
 *  - That is what is last_abandoned for. Each time freeing thread frees an item, it sets last. Allocating thread unsets
 *    last each time it allocates.
 *    Leaving a full head is done by setting bit abandoned. Allocating thread compare exchanxe the whole last_abandoned
 *    flag from 0x00 to 0x01. This way we make sure bit last was not set since full head was detected, and if
 *    this bit was not detected, it means freeing threads did not manage to remove everithing (or remove anything
 *    if allocating thread first unset bit abandoned and then increased the num_full). That is why allocating
 *    thread never leaves an empty head.
 *
 * Allocating x Allocating
 * Can never occur on one head.
 * 
 * Free first item x free last item
 * If last item free is faster at full_or_own - Last item free fails to set full_or_own, but it is ok, because there is at least
 *   the first item free thread freeing as well. 
 * If first item free is fater and unsets full_or_own - That is the normal case. After first item free unsets full_or_own,
 *   it becomas normal freeing thread.
 * 
 * Free last item x Free
 * After a free thread decreases num_full, it does not touch anything from the page. Before that it the num_full is surely not 0.
 * 
 * Free last item x Free last item
 * All threads which decreases num_full to 0 try to free the page. First, the try to get full_or_owned. To proceed that, we must
 * be sure mother meta page still exists. That is done by active_threads counter in the mother page. No one will delete the mother page,
 * with active_threads > 0. If a thread does not get full_or_owned, it is ok to leave, because the full_or_owned is either:
 *   a) owned by allocating thread. Allocating thread can not leave the page if it is empty
 *   b) waits to be unset by first freeing thread. At least that thread will decrease num_full after us again.
 *   c) owned by an other free last thread. That thread is already working on that free.
 * One freeing thread got full_or_owned. What can it find:
 *   a) exists is unset and pointer to the page disappeared. The page we wanted to free is already gone, solved.
 *   b) pointer to the page changed. We got full_or_owned, so we have to take care. But we take care the same way
 *      as in c) and d):
 *   c) num_full is 0. Great, no one can touch the page. Lets free it. If a sleeping thread wakes up later, it will find a)
 *   d) num_full is not 0. No one is allocating, but there is rest of data. Bad situation, but we own the page, so we can
 *      safely increase the num_full to 1. After that, we get rid of full_or owned. This way we got into the same state we
 *      any thread is before decreasing num_full and the same reasons apply.
 * 
 * 
 * 
 * Metapages
 * =========
 * On the beggining, there is one metapage. Once it is full, next metapages are build above it in a tree structure
 * and the original metapage remains as the first leaf. The root is on the greatest level, let's say n, metapages under leaf
 * are level n-1, under them is level n-2 ect. Metapages containing pointers of datapages are considered to be on level 0.
 * (Data pages do not need formal level.) For simplification, no level can be skipped.
 * 
 * How does it work:
 * - Allways enter rcu critical section before going down the tree.
 *   - Freeing thread forbids the way to deleted page (sets full_or_own) and then waits for rcu synchronise before freeing the meta page
 * - Increase active_threads in a meta page each time we need to keep the page which can be possibly freed.
 *   (Increasing heads_count without offering an actual page makes it not possible to free)
 * - Never leave page, where we have set full_or_owned without making sure it is not empty.
 * - If we decreased heads_count of the page to zero, try to grab full_or_owned of a page and try to free a page.
 * - Set full_or_owned of a page before adding its pointer to mother.
 * 
 * Looking for a datapage
 * 1) Enter rcu critical section. (No one is going to delete the root... ...but someone might put a page above it.)
 * 2) Start from the root:
 *    I) Increase active_threads of current meta page
 *    II) Leave rcu critical section
 *    III) If full_heads == maximum number of heads:
 *        If current head is root:
 *        - Allocate new page, init it as metapage with level = old root level + 1.
 *        - set active_threads of new page to 1.
 *        - Let current root be new page child on index 0.
 *        - atomic exchange old root -> new root
 *          - if not success, free new page, decrease active_threads on old root, start from 1)
 *        - set old root pointer to mother to new page. (If a thread has freed the last item from root,
 *          it waits for us to decrease active_threads.)
 *        - decrease active_threads in old root.
 *        - continue to V)
 *        If it is not:
 *        - Decrease active_threads in current head
 *        - Go to step 1) (race occured)
 *    IV) If current page is level 0 (children are data pages), continue to 3)
 *    V) Enter rcu critical section - but be aware that it protects us from race with free, not with another 
 *       allocating thread. The page we grab here might be filled any time.
 *    VI) Find a child with full_or_owned unset and exist set.
 *        If found:
 *        - Get the pointer to the childs page
 *        - Assert it is not NULL
 *        - decrease active_threads in current page
 *        - Go to I) (remain in critical section, child is our current page now)
 *        If not found:
 *        i) leave critical section
 *        ii) increase heads_count
 *        iii) if old heads_count > maximum number of heads
 *          (if a thread wants to delete this head, it increases the heads_count by maximum)
 *          - heads_count--, if heads_count == 0 now, go back to ii)
 *          - active_threads--, start from 1) (race occured)
 *        iv) allocate new head, init it, level = current page level - 1
 *        v) find a page with exists unset - there must be at least one
 *        vi) get full_or_own of that page. If not succeed, look for an other.
 *            a) If succeed, but exists is set
 *              - get the pointer
 *              - increase active_threads of picked page
 *              - decrease heads_count of current page and active_threads of current page
 *                  (We can do that, because the page has at least this picked child)
 *              - drop full_or_owned of the picked page (We can do that because we will alocate here. The only reason to leave
 *                is full page, but full page means we can do that.)
 *              - picked page is new current page, continue to III)
 *            b) Succeed, pointer still not there
 *              - set index of the new page, set exist bit, place pointer
 *              - set active_threads to 1
 *              - decrease active_threads of current page
 *              - drop full_or_owned of the picked page (We can do that because we will alocate here. The only reason to leave
 *                is full page, but full page means we can do that.) Dropping full_or_own here causes implicit lose of heads_count,
 *                because once the page is accesible, it is deletable. It is ok, we keep active threads here.
 *              - picked page is new current page, continue to III)
 * (Now we have level 0 head)
 * 3) Increase full_heads count.
 *    - if there already was maximum of full heads, decrease it. If we decreased it to maximum -1, we should bubble
 *      num_full bit, but there is better thing to do - increase num_full - in this case, we can continue to 4).
 *      if we decreased num_full and there is still too much full heads, we have to look for meta head again.
 * 4) Try to get partial head (Grabing a partialy filled abandoned head)
 * 5) If 5) was no success, allocate new head (Allocating new head from given page of data heads). It is possible
 *    to find a suitable head - partial or empty space for a head, because we increased full_heads. But if we are unable
 *    to find any suitable head for too long, we might behave as if full_heads was more than maximum.
 * 6) If 5) was success, decrease heads_count (and assert it was > 1) Our level 0 data page can not be freed, because we still
 *    implicitly keep heads_count. Our picked data page keeps one heads_count increase.
 * 
 * Free a metapage
 * It is possible to remove only pages with no children.
 * 0) We keep active_threads in mother meta page (level 0) and need to decrease its heads_count
 * 1) decrease heads_count
 * 2) if heads_count > 0 now, we just decrease active_threads and leave. (Once we decrease the active_threads,
 *      we can not touch the head again.)  
 * 3) increase heads_count by maximum of heads. If it was > 0, decrease by maximum - 1 and start from 1) again.
 *    -> child pages can not be added, and child pages are not here
 * 4) set full_or_owned for current metapage.
 *    - if we get here, it means we increased heads_cout from 0 to maximum of heads. Only one thread can do that,
 *      this must pass
 * 5) rcu_sync
 * 6) wait until we are the only ones keeping active_threads.
 * 7) no one can touch this head, assert heads_count is the maximum we have set.
 * 8) set exist to 0, free the page, increase parent active_threads (we are those who keep num_full of
 *    the parent up, touching active_threads is ok even when the child is already gone.)
 *
 * 
 * Deleting a thread
 * 0) We keep full_or_own of a page and want to get rid of it
 * 1) increase num_full (because we both do not lose access to the page and can reuse freeing mechanism we already have.)
 * 2) set last_abandoned to 0x01 (we are abandoning the head)
 * 3) Continue from 2) in Free an item
 */

#define POISON

#include <stdlib.h>
#include <stdint.h>

#include "nest/bird.h"
#include "lib/resource.h"
#include "lib/io-loop.h"


struct data_head
{
  struct mtslab* mtslab;
  struct meta_head* parent;
  u16 index; /* index in parent */
  _Atomic u16 num_full;
  _Atomic byte last_abandoned; /* double flag guarding races between allocating thread and freeing thread. */
  _Atomic u32 used_bits[0]; /* bit set for each page, which is owned by a thread or is full of data.
                                 * At level 0, you are NOT ALLOWED TO EVEN TOUCH ITS POINTER unless it 
                                 * is yours OR you have to free data from it. */
};

struct meta_head
{
  struct mtslab* mtslab;
  struct meta_head *_Atomic parent;
  _Atomic u32 active_threads; /* u16 should be enough, but let's keep it safe for now */
  u16 index;
  u16 level; /* 0 if children are datapages, root has the greatest number */
  _Atomic u16 full_heads; /* used to determine if we can still allocate its heads */
  _Atomic u16 heads_count; /* used to determine if we can free this head */
   u32 _Atomic* exists; /* Bit set for each page which is fully set and working. */
  _Atomic u32 full_or_owned[0]; /* bit set for each item, which is owned by a thread or is full of data.
                                 * At level 0, you are NOT ALLOWED TO EVEN TOUCH ITS POINTER unless it 
                                 * is yours OR you have to free data from it. */
};

typedef struct mtsl_per_thread_info {
  // TODO: once the slab will work in its basic form, these are next steps

  //u16 used_bits_index;			/* Current allocator index into used_bits_local */
  //u16 still_free;			/* Count of certainly free chunks of memory */
  struct data_head * _Atomic head;	/* Head from which the thread is allocating right now. */
  //_Atomic s64 allocated_heads;		/* Statistics of heads allocated in this thread */
  //_Atomic s64 allocated_objs;		/* Statistics of blocks allocated in this thread */
  //_Atomic s64 freed_objs;		/* Statistics of blocks freed in this thread */
  //u32 used_bits_local[0];		/* Allocated block count. Zero bits mean available memory,
	//				   one bits are memory which we have recently allocated
	//				   but may be already freed inbetween. */
} mtsl_pti;

struct mtslab
{
  resource r;
  uint data_size;			/* Block size requested when calling msl_new() */
  uint obj_size;			/* Actual block size allocated */
  uint data_head_size;			/* Total page head size */
  uint meta_head_size;			/* Total page head size */
  uint data_bitfield_len;		/* Actual size of |msl_head->used_bits| */
  uint meta_bitfield_len;		/* Actual size of |msl_head->used_bits| */
  uint objs_per_data_head;			/* How many objects fit into one mslab page */
  uint pages_per_meta_head;			/* How many objects fit into one mslab page */
  struct meta_head *_Atomic root;
  struct bird_thread_end_callback thread_end;	/* Callback for thread end */
  mtsl_pti * thread_head_info;	/* Per-thread info indexed by thread ID */
  _Atomic s64 freed_heads;		/* Statistics of freed heads */
  _Atomic s64 freed_objs;		/* Consolidated statistics of freed blocks from deceased threads */
  _Atomic s64 allocated_heads;		/* Consolidated statistics of allocated heads from deceased threads */
  _Atomic s64 allocated_objs;		/* Consolidated statistics of allocated blocks from deceased threads */
  _Atomic s64 meta_heads_count; /* Statistic */
};

static void mtslab_free(resource *r);
static struct meta_head *mtsl_allocate_meta_page(mtslab *s, uint level, u16 full_heads, u16 heads);
static void mtsl_thread_end(struct bird_thread_end_callback *btec);
static void mtsl_free_meta_page(struct meta_head *h);
static void bubble_full_bit_change(mtslab *s, struct meta_head *h, int full);
static struct resmem mtslab_memsize(resource *r);

static struct resclass mtsl_class = {
  .name = "mtslab",
  .size = sizeof(struct mtslab),
  .free = mtslab_free,
  //.dump = mtslab_dump,
  .memsize = mtslab_memsize,
};


mtslab *
mtsl_new(pool *p, uint size)
{
  mtslab *s = ralloc(p, &mtsl_class);
  s->data_size = size;
  s->obj_size = BIRD_ALIGN(size, CPU_STRUCT_ALIGN);
  s->objs_per_data_head = sl_obj_count(page_size, sizeof(struct data_head), s->obj_size, 1);
  if (!s->objs_per_data_head)
    bug("mtslab: object too large");
  s->pages_per_meta_head = sl_obj_count(page_size, sizeof(struct meta_head), sizeof(void *), 2);
  s->data_bitfield_len = (s->objs_per_data_head + 31) / 32;
  s->meta_bitfield_len = ((s->pages_per_meta_head + 31) / 32) * 2;
  s->data_head_size = BIRD_ALIGN(sizeof (struct data_head) + sizeof(u32) * s->data_bitfield_len, CPU_STRUCT_ALIGN);
  s->meta_head_size = BIRD_ALIGN(sizeof (struct meta_head) + sizeof(u32) * s->meta_bitfield_len * 2, CPU_STRUCT_ALIGN);


  /* We need a block holding the thread-local info pointers.
   * We are lazy and we simply expect that these pointers will always fit
   * into one memory page. All in all, nobody is ever gonna need more than 512
   * threads (and 640 kB of memory, as the legend says). */
  ASSERT_DIE(MAX_THREADS * sizeof (struct mtsl_per_thread_info) <= (unsigned long) page_size);
  void *page = alloc_page();
  memset(page, 0, page_size);
  s->thread_head_info = page; // because thread_head_info is expected to contain more items in the future
  struct meta_head *root = mtsl_allocate_meta_page(s, 0, 0, 0);
  s->root = root;
  atomic_store_explicit(&s->root, root, memory_order_relaxed);
  atomic_store_explicit(&s->meta_heads_count, 1, memory_order_relaxed);
  atomic_store_explicit(&s->allocated_heads, 1, memory_order_relaxed);


  /* Hook the thread end to get rid of active heads linked to that thread */
  s->thread_end = (struct bird_thread_end_callback) {
    .hook = mtsl_thread_end,
  };
  bird_thread_end_register(&s->thread_end);

  return s;
}

/**
 * mtsl_delete - destroy an existing mslab
 * @s: mtslab
 *
 * This function destroys the given mslab. Just a public wrapper over rfree. This calls mtslab_free() back internally.
 */
void mtsl_delete(mtslab *s)
{
  rfree(&s->r);
}

static void
mtsl_free_subtree(struct meta_head *h)
{
  log("mtsl_free_subtree");
  int found = 0;
  struct meta_head **meta_heads = ((void *) h) + h->mtslab->meta_head_size;
  struct data_head **data_heads = ((void *) h) + h->mtslab->meta_head_size;

  for (uint i = 0; i < h->mtslab->meta_bitfield_len; i++)
  {
    u32 bitfield = atomic_load_explicit(&h->exists[i], memory_order_relaxed);
    while (bitfield)
    {
      uint pos = u32_ctz(bitfield);
      bitfield -= 1U << pos;

      if (h->level > 0)
      {
        
        struct meta_head *child =  meta_heads[i * 32 + pos];
        mtsl_free_subtree(child);
      } else
      {
        struct data_head *child = data_heads[i * 32 + pos];
        free_page(child);
      }
      found++;
    }
  }
  ASSERT_DIE(found == h->heads_count);
  free_page(h);
}

static void
mtslab_free(resource *r)
{
  /* At this point, only one thread manipulating the mslab is expected */
  mtslab *s = (mtslab *) r;
  struct meta_head *root = atomic_load_explicit(&s->root, memory_order_relaxed);
  mtsl_free_subtree(root);
}

static bool
mtsl_set_bit(_Atomic u32* field, int pos)
{
  u32 mask = 1U << (pos % 32);
  u32 prev = atomic_fetch_or_explicit(&field[pos / 32], mask, memory_order_relaxed);
  return !(prev & mask);
}

static bool
mtsl_unset_bit(_Atomic u32* field, int pos)
{
  u32 mask = ~0 - (1U << (pos % 32));
  u32 prev = atomic_fetch_and_explicit(&field[pos / 32], mask, memory_order_relaxed);
  return prev & (1U << (pos % 32));
}

static struct meta_head *
mtsl_allocate_meta_page(mtslab *s, uint level, u16 full_heads, u16 heads)
{
  struct meta_head *h = alloc_page();
  ASSERT_DIE(PAGE_HEAD(h) == h);

#ifdef POISON
    memset(h, POISON_MSLAB_NEW_PAGE, page_size); //todo mtslab poison
#endif

  /* Set the thread head info */
  int field_size = s->meta_bitfield_len * sizeof (u32);
  memset(h, 0, sizeof(struct meta_head) + field_size * 2);
  atomic_store_explicit(&h->full_heads, full_heads, memory_order_relaxed);
  atomic_store_explicit(&h->heads_count, heads, memory_order_relaxed);
  h->mtslab = s;
  h->exists =  (void *)h + sizeof(struct meta_head) + field_size;
  h->level = level; /* 0 if children are datapages, root has the greatest number */
  u32 last_full_or_owned = ~((1 << (s->pages_per_meta_head % 32)) - 1);
  log("last_full_or_owned %x", last_full_or_owned);
  /* This is enough, because it is not alloved to manipulate with empty without full_or_owned */
  atomic_store_explicit(&h->full_or_owned[field_size - 1], last_full_or_owned, memory_order_relaxed);
  atomic_fetch_add_explicit(&s->meta_heads_count, 1, memory_order_relaxed);
  atomic_fetch_add_explicit(&s->allocated_heads, 1, memory_order_relaxed);
  return h;
}

static struct data_head *
mtsl_allocate_data_page(mtslab *s)
{
  struct data_head *h = alloc_page();
  ASSERT_DIE(PAGE_HEAD(h) == h);

#ifdef POISON
    memset(h, POISON_MSLAB_NEW_PAGE, page_size); //todo mtslab poison
#endif

  /* Set the thread head info */
  memset(h, 0, s->data_head_size);
  h->mtslab = s;
  u32 last_used_bits = ~((1 << (s->objs_per_data_head % 32)) - 1);
  log("last_used_bits %x page %p", last_used_bits, h);
  atomic_store_explicit(&h->used_bits[s->data_bitfield_len - 1], last_used_bits, memory_order_relaxed);
  /* last_abandoned is implicitly set to 0x00 and that is ok */
  atomic_fetch_add_explicit(&s->allocated_heads, 1, memory_order_relaxed);
  ASSERT_DIE(PAGE_HEAD(h) == h);
  return h;
}

static struct meta_head *
create_new_root(mtslab *s, struct meta_head *old_root)
{
  /* Do not enter without increasing active_threads in current root */
  struct meta_head *new_root = mtsl_allocate_meta_page(s, old_root->level + 1, 1, 1);
  atomic_store_explicit(&new_root->exists[0], 1, memory_order_relaxed);
  atomic_store_explicit(&new_root->full_or_owned[0], 1, memory_order_relaxed);
  atomic_fetch_add_explicit(&new_root->active_threads, 1, memory_order_relaxed);
  struct meta_head** place_heads = ((void *) new_root) + s->meta_head_size;
  place_heads[0] = old_root;

  if (atomic_compare_exchange_strong_explicit(&s->root, &old_root, new_root, memory_order_acq_rel, memory_order_acquire))
  {
    ASSERT_DIE(atomic_exchange_explicit(&old_root->parent, new_root, memory_order_relaxed) == NULL);
    /* at this moment, the old_root might be already empty. In that case, freeing thread is waiting for us to lower
     * the active_threads count.
     * If there were freed some items under old_root, the bubbling thread might stop bubbling at old root.
     * That is a problem, because no else freeing thread would bubble the info to us. That is why we need
     * to proceed the bubbling.
     */
    if (atomic_load_explicit(&old_root->full_heads, memory_order_relaxed) < s->objs_per_data_head)
      bubble_full_bit_change(s, old_root, 0);
    return new_root;
  }

  free_page(new_root);
  atomic_fetch_sub_explicit(&s->meta_heads_count, 1, memory_order_relaxed);
  atomic_fetch_add_explicit(&s->freed_heads, 1, memory_order_relaxed);
  return 0;
}

/* Returns given head if it is not full, new root if the given head was full root,
 * NULL if it was not root and it was full. */
static struct meta_head *
check_head_not_full(mtslab *s, struct meta_head *root, struct meta_head *h)
{
  if (h == NULL)
    return NULL;

  u16 max_heads = h->level ? s->pages_per_meta_head : s->objs_per_data_head;

  if (atomic_load_explicit(&h->full_heads, memory_order_relaxed) >= max_heads)
  {
    /* the head is full */
    if (h == root)
    {
      h = create_new_root(s, root);
      log("new root %p created", h);
      atomic_fetch_sub_explicit(&root->active_threads, 1, memory_order_relaxed);
      return h; /* h is NULL if create_new_root was unsuccesfull */
    } else
    {
      atomic_fetch_sub_explicit(&root->active_threads, 1, memory_order_relaxed);
      return NULL;
    }
  }
  return h;
}

static void
bubble_full_bit_change(mtslab *s, struct meta_head *h, int full)
{
  /* h is expected not to be a empty (we have increased full_heads) */
  struct meta_head *parent = atomic_load_explicit(&h->parent, memory_order_relaxed);

  if (parent = NULL)
    return;

  bool changed;
  uint still_full = full;

  do
  {
    full = still_full;

    /* change the bit */
    if (full)
      changed = mtsl_set_bit(parent->full_or_owned, h->index);
    else
      changed = mtsl_unset_bit(parent->full_or_owned, h->index);

    if (!changed)
      /* The bit was already set correctly - there must be someone else bubbling, we can leave */
      return;

    /* Update num full of the parent */
    if (full)
      atomic_fetch_add_explicit(&h->parent->full_heads, 1, memory_order_relaxed);
    else
      atomic_fetch_sub_explicit(&h->parent->full_heads, 1, memory_order_relaxed);

    /* Bubble to parent */
    bubble_full_bit_change(s, parent, full);
  
    /* Let's see if the value we have set is still valid */
    still_full = atomic_load_explicit(&h->full_heads, memory_order_consume);
  } while ((still_full == s->pages_per_meta_head) != full); /* The original full_heads changed, we have to bubble again */
}

/* Return level 0 metapage. */
static struct meta_head *
look_for_metapage(mtslab *s)
{
  rcu_read_lock(); // We can not touch heads active_thread without beeing locked somehow.
  struct meta_head *root = atomic_load_explicit(&s->root, memory_order_relaxed);
  struct meta_head *h = root;
  atomic_fetch_add_explicit(&h->active_threads, 1, memory_order_relaxed);
  rcu_read_unlock();

  /* We need to reach level 0 (level before datapages) */
  while (h && h->level)
  {
    /* We need to check if the head is full as soon as possible, because num_full is used
     * by freeing threads as well - in that case we detect full head and decrease active_threads.
     * (Increased active_threads is blocking freeing thread.)
     */
    h = check_head_not_full(s, root, h);

    if (h == NULL)
    {
      atomic_fetch_sub_explicit(&h->active_threads, 1, memory_order_relaxed);
      return NULL;
    }

    struct meta_head *new_head = NULL;
    rcu_read_lock(); /* to go down the tree, we need to be locked */

    /* Try to go to partial head */
    for (uint i = 0; i < s->meta_bitfield_len && !new_head; i++) //todo: do this more random
    {
      u32 exist = atomic_load_explicit(&h->exists[i], memory_order_relaxed);
      u32 full_owned = atomic_load_explicit(&h->full_or_owned[i], memory_order_relaxed);
      u32 suitable_bits = exist & ~full_owned;

      if (suitable_bits)
      {
        /* Head on this position seems to be partial. If it is not empty enough, we might
         * end up with no head at all, but that is the risk. */
        uint pos = u32_ctz(suitable_bits);
        struct meta_head **meta_heads = ((void *) h) + s->meta_head_size;
        new_head = meta_heads[i * 32 + pos];
        atomic_fetch_add_explicit(&new_head->active_threads, 1, memory_order_consume);
      }
    }
    rcu_read_unlock();

    if (new_head)
      /* we can do this, because we have increased active_threads in new head */
      atomic_fetch_sub_explicit(&h->active_threads, 1, memory_order_consume);
    else
    {
      /* try to allocate new head */

      uint heads = atomic_fetch_add_explicit(&h->heads_count, 1, memory_order_relaxed);

      while (heads > s->pages_per_meta_head)
      {
        /* if heads_count >= pages_per_meta_head, it means that there is no free space to store new pointer or 
         * this meta head is getting ready to be deleted.
         */
        heads = atomic_fetch_sub_explicit(&h->heads_count, 1, memory_order_relaxed);
     
        if (heads < s->pages_per_meta_head)
          heads = atomic_fetch_add_explicit(&h->heads_count, 1, memory_order_relaxed);
        else
        {
          atomic_fetch_sub_explicit(&h->active_threads, 1, memory_order_relaxed);
          return NULL;
        }
      }

      atomic_fetch_sub_explicit(&h->active_threads, 1, memory_order_relaxed);

      /* Now we know there exists our space where to put new head, let's find it */

      for (uint i = 0; !new_head; i++)
      {
        i = i % s->meta_bitfield_len;
        u32 exist = atomic_load_explicit(&h->exists[i], memory_order_relaxed);
        u32 full_owned = atomic_load_explicit(&h->full_or_owned[i], memory_order_relaxed);
        u32 suitable_bits = ~exist & ~full_owned;

        while (suitable_bits && !new_head)
        {
          uint pos = u32_ctz(suitable_bits);
          suitable_bits -= 1U << pos;
          u32 prev = atomic_fetch_or_explicit(&h->full_or_owned[i], 1U << pos, memory_order_relaxed);

          if (!(prev & (1U << (pos % 32))))
          {
            /* we got the head */
            new_head = mtsl_allocate_meta_page(s, h->level - 1, 0, 0);
            atomic_fetch_add_explicit(&new_head->active_threads, 1, memory_order_relaxed);
            atomic_fetch_or_explicit(&h->exists[i], 1U << pos, memory_order_relaxed);
            struct meta_head** place_heads = ((void *) h) + s->meta_head_size;
            place_heads[i * 32 + pos] = new_head;
            new_head->index = i * 32 + pos;
          }
        }

        /* If someone frees a place we have already checked and allocates a place we are going to see, we might
         * check the whole bitfield without finding any place */
        if (i == s->meta_bitfield_len && !new_head)
          log(L_WARN "mtslab: search for space lasts longer than expected. If too frequent, there might be bug.");
      }
    }

    h = new_head;
  }

  /* Now we have level 0 meta head with increased active_threads. */

  h = check_head_not_full(s, root, h);
  if (h == NULL)
    return NULL;
  log("found h %p level %i", h, h->level);
  if (h->level > 0)
  {
    atomic_fetch_sub_explicit(&h->active_threads, 1, memory_order_relaxed);
    return NULL;
  }

  /* Increase heads count */
  u16 fulls = atomic_fetch_add_explicit(&h->full_heads, 1, memory_order_consume);
  while (fulls > s->pages_per_meta_head)
  {
    /* This is a bit more complicated. The thread which hits objs_per_data_head or objs_per_data_head - 1
     * has to bubble full_or_owned bits.
     */
    fulls = atomic_fetch_sub_explicit(&h->full_heads, 1, memory_order_consume);
    if (fulls <= s->pages_per_meta_head)
      /* Maybe we dinged the number of num_full needed to bubble, but that means there is space and we can fill
       * it instead. */
      fulls = atomic_fetch_add_explicit(&h->full_heads, 1, memory_order_consume);
    else
    {
      /* we lost. Nothing to bubble. */
      atomic_fetch_sub_explicit(&h->active_threads, 1, memory_order_consume);
      return NULL;
    }
  }

  atomic_fetch_add_explicit(&h->heads_count, 1, memory_order_consume);
  atomic_fetch_sub_explicit(&h->active_threads, 1, memory_order_consume);

  if (fulls == s->objs_per_data_head)
    /* We reached maximum of items in the head - Let's say others here is nothing to grab */
    bubble_full_bit_change(s, h, 1);

  ASSERT_DIE(h->level == 0);
  return h;
}

static struct data_head *
look_for_datapage(mtslab *s)
{
  struct meta_head *h = NULL;
  while (h == NULL)
    h = look_for_metapage(s);
  /* We have a metapage with increased both full heads counter and heads counter. What we need now is to set a full_or_own bit,
   * preferably to an abandoned head
   */
  ASSERT_DIE(h->level == 0);
  log("look for datapage h %p exists[0] %x", h, h->exists[0]);

  bool first_run = 1;
  while (true)
  {
    for (uint i = 0; i < s->meta_bitfield_len; i++)
    {
      u32 suitable_bits = ~atomic_load_explicit(&h->full_or_owned[i], memory_order_relaxed);;
      struct data_head *new_head = NULL;

      if (first_run)
      {
        /* Partialy filled heads are preffered. If we are searching the field for the first time, we ignore
         * places where we can add new heads */
        u32 existing = atomic_load_explicit(&h->exists[i], memory_order_relaxed);
        suitable_bits = suitable_bits & existing;
      }

      while (suitable_bits && !new_head)
      {
        uint pos = u32_ctz(suitable_bits);
        suitable_bits -= 1U << pos;

        /* Try to make the head ours */
        if (!mtsl_set_bit(h->full_or_owned, pos + 32 * i)){
          log("cant get head od i %i pos %i", i, pos);
          continue;}

        log("set bit %x exist on i %i (pos %i)",1U << pos, i, pos);
        u32 existed = atomic_fetch_or_explicit(&h->exists[i], 1U << pos, memory_order_relaxed);

        if (existed & 1U << pos)
        {
          /* we got abandoned head */
          log("got abandoned head i %i pos %i", i, pos);
          atomic_fetch_sub_explicit(&h->heads_count, 1, memory_order_consume);
          struct data_head** place_heads = ((void *) h) + s->meta_head_size;
          struct data_head* data_head = place_heads[i * 32 + pos];
          log("head already exists pos %i %p index %i", pos, data_head, data_head->index);
          ASSERT_DIE(data_head->mtslab);
          return data_head;
        } else
        {
          /* we got free space to put new head in */
          
          struct data_head * data_head = mtsl_allocate_data_page(s);
          log("got place for head i %i pos %i, new head %p", i, pos, data_head);
          ASSERT_DIE(data_head->mtslab);
          data_head->parent = h;
          struct data_head** place_heads = ((void *) h) + s->meta_head_size;
          data_head->index = i * 32 + pos;
          place_heads[i * 32 + pos] = data_head;
          log("new head pos %i %p index %p", pos, data_head, data_head->index);
          return data_head;
        }
      }
    }
    first_run = false;
  }
}

void *
mtsl_alloc(mtslab *s)
{
  mtsl_pti *ti = &s->thread_head_info[THIS_THREAD_ID]; // We will very likely transform this to look like mslab

  if (ti->head == NULL){
    log("look for head ti %p", s->thread_head_info);
    ti->head = look_for_datapage(s);}
  
  ASSERT_DIE(atomic_load(&ti->head->parent->full_or_owned[ti->head->index/32]) & 1 << (ti->head->index %32));
  if (atomic_load_explicit(&ti->head->num_full, memory_order_relaxed) == s->objs_per_data_head)
  {
    log("head full %p index %i", ti->head, ti->head->index);
    byte expected = 0x00;

    /* Lets get rid of full head - if we do not succeed, it means it is not full */
    if (atomic_compare_exchange_strong_explicit(
      &ti->head->last_abandoned, &expected, 0x01, memory_order_acq_rel, memory_order_acquire))
      {
      ti->head = look_for_datapage(s);
      log("head abandoned, found new %p slab %p", ti->head, ti->head->mtslab);
      }
  }

  atomic_store_explicit(&ti->head->last_abandoned, 0x00, memory_order_relaxed);
  atomic_fetch_add_explicit(&ti->head->num_full, 1, memory_order_relaxed);

  for (uint i = 0; i < s->data_bitfield_len; i++)
  {
    u32 suitable_bits = ~atomic_load_explicit(&ti->head->used_bits[i], memory_order_relaxed);
    //log("head %p suitable bits %x", ti->head, suitable_bits);

    if (suitable_bits)
    {
      uint pos = u32_ctz(suitable_bits);
      mtsl_set_bit(ti->head->used_bits, i * 32 + pos);
      void *ret =  ((void *) ti->head) + s->data_head_size + (i * 32 + pos) * s->obj_size;
      ASSERT_DIE(ti->head->mtslab);
      //log("mtslab returning %p from head %p head index %i on index %i, thread %i slab %p ti %p", ret, ti->head, ti->head->index, pos, THIS_THREAD_ID, s, &ti);
      ASSERT_DIE(atomic_load(&ti->head->parent->full_or_owned[ti->head->index/32]) & 1 << (ti->head->index % 32));
      atomic_fetch_add_explicit(&s->allocated_objs, 1, memory_order_relaxed);
      return ((void *) ti->head) + s->data_head_size + (i * 32 + pos) * s->obj_size;
    }
  }
  bug("mtslab: no item for allocation found");
}

void *
mtsl_allocz(mtslab *s)
{
  void *obj = mtsl_alloc(s);
  memset(obj, 0, s->data_size);
  return obj;
}

static void
mtsl_mark_freed(struct data_head *h)
{
  struct meta_head *parent = h->parent;
  byte last_abandoned = 0x10;
  last_abandoned = atomic_exchange_explicit(&h->last_abandoned, last_abandoned, memory_order_relaxed);
  u16 index = h->index;
  mtslab *s = h->mtslab;

  if (last_abandoned & 0x01)
  {
    log(" FOUND ABANDONED %p index %i", h, h->index);
    /* We are the first ones to free from full head. Our duty is to make it open for future allocations */
    mtsl_unset_bit(parent->full_or_owned, index);
    atomic_fetch_sub_explicit(&parent->full_heads, 1, memory_order_relaxed);
    /* if an allocating thread grabs this head right now, it might see num_full at its maximum,
     * but that is not an issue, because we already updated last_abandoned, it would found out there is
     * actually a place for allocation.
     */
  }

  atomic_fetch_add_explicit(&parent->active_threads, 1, memory_order_consume);

  num_full_decrease:
  u16 num_full = atomic_fetch_sub_explicit(&h->num_full, 1, memory_order_consume);
  /* We have lost right to touch data_head right now */
  if (num_full > 1)
  {
    atomic_fetch_sub_explicit(&parent->active_threads, 1, memory_order_consume);
    return;
  }
  /* We should free the page */
  log("we should free page %p", h);
  if (!mtsl_set_bit(parent->full_or_owned, index))
  {
    /* The full or owned was already taken, we can leave. */
    atomic_fetch_sub_explicit(&parent->active_threads, 1, memory_order_consume);
    return;
  }

  /* refresh pointer to the data page (we have lost rights to it, remember?) */
  struct data_head **data_heads = ((void *) parent) + s->meta_head_size;
  h = data_heads[index];
  if (h == NULL)
  {
    log("freee freee race lost");
    mtsl_unset_bit(parent->full_or_owned, index);
    atomic_fetch_sub_explicit(&parent->active_threads, 1, memory_order_consume);
    return;
  }

  if (atomic_load_explicit(&h->num_full, memory_order_relaxed))
  {
    log("freee alloc race lost");
    /* someone managed to increase num_full - we have to safely disappear. Lets' get into a state we know already. */
    atomic_fetch_add_explicit(&h->num_full, 1, memory_order_consume);
    mtsl_unset_bit(parent->full_or_owned, index);
    goto num_full_decrease;
  }

  /* Now we can safely free the data page */
  ASSERT_DIE(mtsl_unset_bit(parent->exists, index));
  log("actually free head %p index %p", h, index);
  free_page(h);
  atomic_fetch_add_explicit(&s->freed_heads, 1, memory_order_relaxed);
  atomic_fetch_sub_explicit(&parent->heads_count, 1, memory_order_relaxed);
  mtsl_unset_bit(parent->full_or_owned, index);
  mtsl_free_meta_page(parent); /* Here the active threads will be lowered */
}


void
mtsl_free(void *oo)
{
  struct data_head *h = PAGE_HEAD(oo);
  struct mtslab *s = h->mtslab;
  
  //log("free %p, slab %p head %p", oo, s, h);

#ifdef POISON
  memset(oo, POISON_MSLAB_FREE_ITEM, s->data_size);
#endif

  uint offset = oo - ((void *) h) - s->data_head_size;
  ASSERT_DIE(offset % s->obj_size == 0);
  uint pos = offset / s->obj_size;
  ASSERT_DIE(pos < s->objs_per_data_head);

  /* Remove the corresponding bit from bitfield */
  ASSERT_DIE(mtsl_unset_bit(h->used_bits, pos));
  atomic_fetch_add_explicit(&s->freed_objs, 1, memory_order_relaxed);

  mtsl_mark_freed(h);
}

static void
mtsl_free_meta_page(struct meta_head *h)
{
  /* Our task is to decrease heads_count and if we decrease to 0,
   * free the head and propagate the info further.
   */
  /* we keep active_threads in h */
  bool delete = false;

  struct meta_head *parent = atomic_load_explicit(&h->parent, memory_order_relaxed);
  if (parent == NULL)
  {
    /* looks like we are the root */
    atomic_fetch_sub_explicit(&h->active_threads, 1, memory_order_relaxed);
    return;
  }

  while (!delete)
  {
    /* Deleting thread is the thread which manages to increase heads_count from exactly 0 to pages_per_meta_head. */
    if (atomic_fetch_sub_explicit(&h->heads_count, 1, memory_order_consume) > 1)
    {
      /* no free needed */
      atomic_fetch_sub_explicit(&h->active_threads, 1, memory_order_relaxed);
      return;
    }
    /* the while and fetch_sub is possible to replace with compare exchange strong */
    if (atomic_fetch_add_explicit(&h->heads_count, h->mtslab->pages_per_meta_head, memory_order_consume) > 0)
      atomic_fetch_sub_explicit(&h->heads_count, h->mtslab->pages_per_meta_head - 1, memory_order_consume);
    else
      delete = true;
  }

  ASSERT_DIE(mtsl_set_bit(parent->full_or_owned, h->index));

  /* wait for threads going down the tree */
  synchronize_rcu();

  /* wait for threads operating with this head. But no worry, they will find out maximum of heads and leave. */
  while (atomic_load_explicit(&h->active_threads, memory_order_relaxed) > 1); /* this should not take long */

  /* We set number of heads to maximum, no one could add. */
  ASSERT_DIE(atomic_load_explicit(&h->heads_count, memory_order_relaxed) == h->mtslab->pages_per_meta_head);

  ASSERT_DIE(mtsl_unset_bit(parent->exists, h->index));
  atomic_fetch_add_explicit(&parent->active_threads, 1, memory_order_relaxed);
  u16 index = h->index;
  log("free metapage %p", h);
  atomic_fetch_sub_explicit(&h->mtslab->meta_heads_count, 1, memory_order_relaxed);
  atomic_fetch_add_explicit(&h->mtslab->freed_heads, 1, memory_order_relaxed);
  free_page(h);

  mtsl_unset_bit(parent->full_or_owned, index);
  mtsl_free_meta_page(parent);
}

static struct resmem
mtslab_memsize(resource *r)
{
  ASSERT_DIE(birdloop_current == &main_birdloop);
  mtslab *s = (mtslab *) r;
  u64 effective = (atomic_load_explicit(&s->allocated_objs, memory_order_relaxed)
                 - atomic_load_explicit(&s->freed_objs, memory_order_relaxed)) * s->data_size;
  u64 overhead = (atomic_load_explicit(&s->allocated_heads, memory_order_relaxed)
                - atomic_load_explicit(&s->freed_heads, memory_order_relaxed)) * page_size;
  overhead = overhead + sizeof(struct mtslab) - effective;
  //log("eff %i over %i objs %i freed %i heads %i freed %i meta %i", effective, overhead, atomic_load_explicit(&s->allocated_objs, memory_order_relaxed),
//atomic_load_explicit(&s->freed_objs, memory_order_relaxed), atomic_load_explicit(&s->allocated_heads, memory_order_relaxed),
//atomic_load_explicit(&s->freed_heads, memory_order_relaxed), atomic_load_explicit(&s->meta_heads_count, memory_order_relaxed));
  return (struct resmem) {
    .effective = effective,
    .overhead = overhead,
  };
}

static void mtsl_thread_end(struct bird_thread_end_callback *btec)
{
  SKIP_BACK_DECLARE(mtslab, s, thread_end, btec);

  /* Passing statistic to mslab struct */
  struct mtsl_per_thread_info ti = s->thread_head_info[THIS_THREAD_ID];

  /* Never used from that thread, yay! */
  if (!ti.head)
    return;

  struct data_head *h = ti.head;

  /* Getting rid of such a head is not easy, since we have to be sure we did not left an empty head. 
     Plus, once we set the abandoned_bit, we are not allowed to touch the head if we do not increase its num_full before. */
  atomic_fetch_add_explicit(&h->num_full, 1, memory_order_relaxed);
  atomic_store_explicit(&h->last_abandoned, 0x01, memory_order_relaxed);

  atomic_fetch_add_explicit(&h->num_full, 1, memory_order_relaxed);
  mtsl_mark_freed(h);
}
#undef POISON
