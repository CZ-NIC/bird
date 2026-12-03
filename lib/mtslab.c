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
 *    lower part is count of allocated chunks of data.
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
 *    Leaving a full head is done by setting bit abandoned. Allocating thread compare exchanxe the whole last_leaved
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
 *          the result might be empty old root page. Since this is possible only for index 0 on each level and
 *          the heads remain safely in the tree, it is not considered as problem.)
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
 * 3) Increase heads_count, then decrease active_threads (keeping active threads would be nice, but we do not want
 *      freeing threads to wait for too long in case of race.)
 * 4) Increase full_heads count. If it is at the maximum of heads now, bubble it upwards (Bubbling full_or_owned bits)
 *    - If it is more than maximum, possible race occured
 *      - increase active_threads in current head (if there is freeing thread, it must wait)
 *      - decrease full_heads
 *      - decrease heads_count (we still keep active_threads, no one could free the current head)
 *      - if heads_count < maximum of heads, we might increase it, decrease active_heads and start 4) again
 *          - if we decreased heads_count to 0, we have to increase it again, decrease active_heads and start 4) again
 *      - decrease active_heads and start from 1) again
 * 5) Try to get partial head (Grabing a partialy filled abandoned head)
 * 6) If 5) was no success, allocate new head (Allocating new head from given page of data heads). It is possible
 *    to find a suitable head - partial or empty space for a head, because we increased full_heads. But if we are unable
 *    to find any suitable head for too long, we might behave as if full_heads was more than maximum.
 * 7) If 5) was success, decrease heads_count (and assert it was > 1) Our level 0 data page can not be freed, because we still
 *    implicitly keep heads_count. Our picked data page keeps one heads_count increase.
 * 
 * Free a metapage
 * It is possible to remove only pages with no children.
 * 0) We keep active_threads in mother meta page (level 0) and need to decrease its heads_count
 * 1) decrease heads_count
 * 2) if heads_count > 0 now, we just decrease active_threads and leave. (Once we decrease the active_threads,
 *      we can not touch the head again.)
 * 3) set full_or_owned for current metapage.
 *    - if full_or_owned was already set, it means someone is already trying to delete the head. This might happen,
 *        if a quick allocating thread managed to allocate and fullfill a data head under us, and second freeing thread
 *        managed to empty and delete it. In this case, our current head could never be freed, because we keep active_threads.
 *        -> decrease active_threads and leave.
 * 4) rcu_sync
 *    - no allocating thread can come now.
 * 5) wait until we are the only ones keeping active_threads.
 * 6) if heads_count > 0 - we lost the race with alloc
 *    - unset full_or_owned
 *    - check heads_count is still > 0. If it is 0, repeat from 2)
 *      If it is greater, just decrease active_threads and leave.
 * 7) set exist to 0, free the page, increase parent active_threads (we are those who keep num_full of
 *    the parent up, touching active_threads is ok even when the child is already gone.)
 * 
 *
 * 
 * Deleting a thread
 * 0) We keep full_or_own of a page and want to get rid of it
 * 1) if num_full > 0, try to exchange last_abandoned 0x00 -> 0x01. If success, leave.
 *    (This step is necessary only if the data head is full.)
 * 2) increase num_full (because we both do not lose access to the page and can reuse freeing mechanism we already have.)
 * 3) Continue from 2) in Free an item
 */ 