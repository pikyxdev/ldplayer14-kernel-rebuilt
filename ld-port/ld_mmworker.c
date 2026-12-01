// SPDX-License-Identifier: GPL-2.0
/*
 * mm/ld_mmworker.c — LDPlayer page-cache reclaim governor (reconstructed).
 *
 * Function-level reconstruction of the LDPlayer 14 kernel additions
 * shipped in the mm region (0xffffffff811ea460-0xffffffff811eb0e0 and
 * 0xffffffff811db3c0/0xffffffff811dce60 forks), driven by the
 * __FILE__ string "mm/ld_mmworker.c" and the initcall
 * __initcall__kmod_ld_mmworker__362_179_ld_reclaim_initcall7.
 *
 * Behavior: when a GFP_KERNEL-class allocation happens while the node
 * file cache exceeds a per-profile limit (see ld_cache_limits below),
 * the allocator queues one asynchronous reclaim job on system_wq that
 * first reclaims inside the allocator's memcg, then globally, until
 * the cache is back under the limit.  Apps in the 19-entry list below
 * (LDPlayer's "big app" list) suppress the reclaim for 900 jiffies per
 * hit — game/app performance protection on an emulator.
 */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/init.h>
#include <linux/jiffies.h>
#include <linux/mm.h>
#include <linux/mmzone.h>
#include <linux/gfp.h>
#include <linux/spinlock.h>
#include <linux/workqueue.h>
#include <linux/string.h>
#include <linux/memcontrol.h>
#include <linux/vmstat.h>
#include <linux/atomic.h>
#include <linux/ld_kcfg.h>
#include "internal.h"


int sysctl_multi_user;
int sysctl_disk_ssd = 1;

static const char *ld_skip_free_cache_pkgs[19] = {
/* LDPlayer protected-app list (@ 0xffffffff8208b330 in the shipped image, 19 entries) */
        "com.ss.android.ugc.aweme",
        "com.phoenix.read",
        "com.dragon.read",
        "com.xs.fm",
        "com.xs.fm.lite",
        "com.smile.gifmaker",
        "tv.danmaku.bili",
        "com.ss.android.ugc.live",
        "com.tencent.tmgp.sgame",
        "com.ss.android.ugc.trill",
        "com.zhiliaoapp.musically",
        "com.ss.android.ugc.trill",
        "com.ss.android.ugc.aweme.mobile",
        "com.ss.android.ugc.tiktok.lite",
        "com.zhiliaoapp.musically.go",
        "com.google.android.youtube",
        "com.phoenix.read.oversea.gp",
        "com.kylin.read",
        "com.phoenix.read",
};

static unsigned long last_trigger_jiffies;

/*
 * node file cache = NR_FILE_PAGES - NR_SHMEM.
 * (The shipped image indexes vm_node_stat[19] / vm_node_stat[23]; the
 * shipped tree evidently carries 8 LDPlayer-added node stat items
 * before NR_FILE_PAGES, so those indices correspond to the classic
 * FILE_PAGES/SHMEM pair reproduced here by name.)
 */
long ld_current_file_cache_pages(void)
{
        long a, b;

        a = atomic_long_read(&vm_node_stat[NR_FILE_PAGES]);
        if (a < 0)
                a = 0;
        b = atomic_long_read(&vm_node_stat[NR_SHMEM]);
        if (b < 0)
                b = 0;
        return a - b;
}

unsigned long ld_get_cache_limit(void)
{
        /*
         * Page-cache ceilings in pages, indexed by
         * [2 * (sysctl_multi_user > 0) + (sysctl_disk_ssd == 1)]
         * (shipped values @ 0xffffffff82067920 as the function-static
         * array — hence the kallsyms name
         * ld_get_cache_limit.cache_limits in the shipped image).
         */
        static unsigned long cache_limits[4]
		__asm__("ld_get_cache_limit.cache_limits") = {
                81920,  /* multi=0, ssd=0: 320 MiB */
                81920,  /* multi=0, ssd=1 */
                65536,  /* multi=1, ssd=0: 256 MiB */
                25600,  /* multi=1, ssd=1: 100 MiB */
        };
        unsigned long multi = sysctl_multi_user > 0 ? 2 : 0;
        unsigned long ssd = sysctl_disk_ssd == 1 ? 1 : 0;

        return cache_limits[multi + ssd];
}

#define LD_SKIP_FREE_WINDOW     900     /* jiffies, 0x384 */

bool ld_skip_free_cache(void)
{
        unsigned long now = jiffies;
        bool matched = false;
        int i;

        if (last_trigger_jiffies != 0 &&
            (long)(last_trigger_jiffies - now + LD_SKIP_FREE_WINDOW) >= 0)
                return true;
        {
                char cmd[64];

                if (ld_current_android_cmdline_cache(cmd, sizeof(cmd))) {
                        for (i = 0; i < 19; i++) {
                                if (!strcmp(cmd, ld_skip_free_cache_pkgs[i])) {
                                        last_trigger_jiffies = now;
                                        matched = true;
                                        break;
                                }
                        }
                }
        }
        return matched;
}

/*
 * One-shot async reclaim context: the memcg of whichever task tripped
 * the limit is pinned (css refcount) so the worker can reclaim inside
 * it, then cleared again.
 */
static struct {
        struct work_struct work;
        struct mem_cgroup *memcg;
        gfp_t gfp;
        int busy;
        bool enabled;
} ld_reclaim_ctx;

void ld_async_reclaim(gfp_t gfp)
{
        struct mem_cgroup *memcg;

        if (!ld_reclaim_ctx.enabled)
                return;
        if (cmpxchg(&ld_reclaim_ctx.busy, 0, 1) != 0)
                return;

        memcg = mem_cgroup_from_task(current);
        if (ld_reclaim_ctx.memcg) {
                if (ld_reclaim_ctx.gfp)
                        WARN_ON(1);
        } else if (WARN_ON(ld_reclaim_ctx.gfp)) {
                /* ctx.gfp set but no memcg: inconsistent */
        }

        if (memcg) {
                rcu_read_lock();
                if (percpu_ref_tryget(&memcg->css.refcnt))
                        ld_reclaim_ctx.memcg = memcg;
                rcu_read_unlock();
        }
        ld_reclaim_ctx.gfp = gfp;
        queue_work_on(WORK_CPU_UNBOUND, system_wq, &ld_reclaim_ctx.work);
}

static void ld_reclaim_worker(struct work_struct *work)
{
        long pages = ld_current_file_cache_pages();
        unsigned long limit = ld_get_cache_limit();
        unsigned long target, freed = 0;
        struct mem_cgroup *memcg;

        if (pages - limit < 0x21)
                target = 0x20;
        else
                target = pages - limit;
        if (pages <= limit)
                target = 0x20;

        memcg = ld_reclaim_ctx.memcg;
        ld_reclaim_ctx.memcg = NULL;
        if (memcg) {
                freed = ld_try_to_free_mem_cgroup_pages(memcg, target,
                                                        ld_reclaim_ctx.gfp, 4);
                css_put(&memcg->css);
        }
        if (target > freed)
                ld_try_to_free_pages(
                        node_zonelist(first_online_node, GFP_KERNEL),
                        9, GFP_KERNEL, NULL, target - freed);

        ld_reclaim_ctx.gfp = 0;
        ld_reclaim_ctx.busy = 0;
}

static int __init ld_reclaim_initcall(void)
{
        INIT_WORK(&ld_reclaim_ctx.work, ld_reclaim_worker);
        ld_reclaim_ctx.memcg = NULL;
        ld_reclaim_ctx.gfp = 0;
        ld_reclaim_ctx.busy = 0;
        ld_reclaim_ctx.enabled = true;
        return 0;
}
/* shipped: __initcall__kmod_ld_mmworker__362_179_ld_reclaim_initcall7 (level 7 = late) */
late_initcall(ld_reclaim_initcall);
MODULE_LICENSE("GPL");
