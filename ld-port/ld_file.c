// SPDX-License-Identifier: GPL-2.0
/*
 * fs/ld_file.c — LDPlayer ld_* file/uid helpers (reconstructed).
 *
 * Function-level reconstruction of the LDPlayer 14 kernel additions
 * shipped at 0xffffffff8109c180 (uid helpers), 0xffffffff811ea460/
 * 0xffffffff811ea6d0 (cmdline cache pair) and 0xffffffff81253800
 * (ld_skip_file), plus the g_whitelist data at 0xffffffff823404e0.
 *
 * App-identity tracking: the guest signals app starts by unlinking
 * "/mnt/expand/data/<app_uid>/<package>" (hook in do_unlinkat);
 * ld_update_android_cmdline_cache() records uid -> package in an
 * 80-slot LRU cache; ld_current_android_cmdline_cache() answers
 * "what package is current?" for every kcfg hook.
 *
 * ld_skip_file() is the root-toggle "wall": when the guest writes
 * /mnt/expand/no_su (root toggle OFF) any path ending in "su" is
 * hidden (-ENOENT) from path walks, except /system/bin/su when the
 * kcfg NameInfo/PathInfo/SpecInfo rules take over per-package hiding.
 */
#include <linux/kernel.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/cred.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/path.h>
#include <linux/namei.h>
#include <linux/dcache.h>
#include <linux/fs.h>
#include <linux/jiffies.h>
#include <linux/ld_kcfg.h>

/*
 * LDPlayer's own packages (g_whitelist @ 0xffffffff823404e0 in the
 * shipped kernel, 9 entries — the prefix entries "com.android." and
 * "android.process." only matter to the strstr()/prefix users).
 */
const char *g_whitelist[9] = {
        "com.android.ld.appstore",
        "com.ldmnq.launcher",
        "com.android.flysilkworm",
        "com.cyanogenmod.filemanager",
        "com.android.",
        "android.ext.services",
        "android.process.",
        "com.moaigames.ti",
        "com.moaigames.tworld",
};

/* ---- uid helpers (identical twins, 0x40 bytes each in the shipped image) ---- */

int ld_get_android_app_uid(void)
{
        struct task_struct *t = current;

        if (!t || !t->cred || !t->mm)
                return -1;
        return t->cred->uid.val > 9999 ? t->cred->uid.val : -1;
}

int ld_current_android_uid(void)
{
        struct task_struct *t = current;

        if (!t || !t->cred || !t->mm)
                return -1;
        return t->cred->uid.val > 9999 ? t->cred->uid.val : -1;
}

/* ---- uid -> package cmdline cache (80 slots of 0x80 bytes) ---- */

#define LD_CMD_CACHE_SLOTS      80
#define LD_CMD_LEN              120     /* 0x80 - 8 */

struct ld_cmd_entry {
        int uid;
        int stamp;              /* -1 = pinned (whitelisted) */
        char cmd[LD_CMD_LEN];
};

static struct ld_cmd_entry ld_cmd_cache[LD_CMD_CACHE_SLOTS];
static spinlock_t ld_cmd_lock;
static int ld_cmd_total;

char *ld_current_android_cmdline_cache(char *buf, int len)
{
        int uid, i;

        buf[0] = '\0';
        uid = ld_current_android_uid();
        if (uid == -1)
                return NULL;
        spin_lock(&ld_cmd_lock);
        if (++ld_cmd_total == -1) {
                /*
                 * 2^31 wrap: rebuild — drop entries with stamp != -1
                 * (compaction, re-scanned on a dead slot).
                 */
                ld_cmd_total = 0;
                for (i = 0; i < LD_CMD_CACHE_SLOTS; ) {
                        int j;

                        if (ld_cmd_cache[i].uid == 0)
                                goto scan;
                        if (ld_cmd_cache[i].stamp == -1) {
                                i++;
                                continue;
                        }
                        for (j = i; j + 1 < LD_CMD_CACHE_SLOTS &&
                                   ld_cmd_cache[j + 1].uid != 0; j++)
                                ld_cmd_cache[j] = ld_cmd_cache[j + 1];
                        memset(&ld_cmd_cache[LD_CMD_CACHE_SLOTS - 1], 0,
                               sizeof(ld_cmd_cache[0]));
                }
        }
scan:
        for (i = 0; i < LD_CMD_CACHE_SLOTS; i++) {
                if (ld_cmd_cache[i].uid == uid) {
                        if (ld_cmd_cache[i].stamp != -1)
                                ld_cmd_cache[i].stamp = ld_cmd_total;
                        strncpy(buf, ld_cmd_cache[i].cmd, len);
                        buf[len - 1] = '\0';
                        spin_unlock(&ld_cmd_lock);
                        return buf;
                }
        }
        spin_unlock(&ld_cmd_lock);
        return NULL;
}

bool ld_update_android_cmdline_cache(int uid, const char *cmd, bool whitelisted)
{
        int i;

        if (ld_current_android_uid() != -1)
                return false;
        spin_lock(&ld_cmd_lock);
        if (++ld_cmd_total == -1) {
                ld_cmd_total = 0;
                for (i = 0; i < LD_CMD_CACHE_SLOTS; ) {
                        int j;

                        if (ld_cmd_cache[i].uid == 0)
                                break;
                        if (ld_cmd_cache[i].stamp == -1) {
                                i++;
                                continue;
                        }
                        for (j = i; j + 1 < LD_CMD_CACHE_SLOTS &&
                                   ld_cmd_cache[j + 1].uid != 0; j++)
                                ld_cmd_cache[j] = ld_cmd_cache[j + 1];
                        memset(&ld_cmd_cache[LD_CMD_CACHE_SLOTS - 1], 0,
                               sizeof(ld_cmd_cache[0]));
                }
        }

        /* existing entry with the same package name */
        for (i = 0; i < LD_CMD_CACHE_SLOTS; i++) {
                if (ld_cmd_cache[i].uid != 0 &&
                    !strcmp(ld_cmd_cache[i].cmd, cmd)) {
                        ld_cmd_cache[i].uid = uid;
                        if (!whitelisted)
                                ld_cmd_cache[i].stamp = ld_cmd_total;
                        goto unlock;
                }
        }

        /* victim: first empty slot (stamp == 0), else minimum stamp
         * (pinned entries have stamp == -1 and never lose the LRU scan) */
        {
                int victim = -1;
                unsigned int min;

                for (i = 0; i < LD_CMD_CACHE_SLOTS; i++) {
                        if (ld_cmd_cache[i].stamp == 0) {
                                victim = i;
                                break;
                        }
                }
                if (victim < 0) {
                        min = (unsigned int)ld_cmd_cache[0].stamp;
                        victim = 0;
                        for (i = 1; i < LD_CMD_CACHE_SLOTS; i++) {
                                if ((unsigned int)ld_cmd_cache[i].stamp < min) {
                                        min = (unsigned int)ld_cmd_cache[i].stamp;
                                        victim = i;
                                }
                        }
                        if (min == (unsigned int)-1)
                                victim = -1;    /* all slots pinned */
                }
                if (victim >= 0) {
                        ld_cmd_cache[victim].uid = uid;
                        ld_cmd_cache[victim].stamp = whitelisted ? -1 : ld_cmd_total;
                        strncpy(ld_cmd_cache[victim].cmd, cmd, 0x77);
                        ld_cmd_cache[victim].cmd[0x77] = '\0';
                }
        }
unlock:
        spin_unlock(&ld_cmd_lock);
        return true;
}

/* ---- the su-wall ---- */

/*
 * su-state machine: "/mnt/expand/no_su" (root off) => 1 (hide),
 * "/mnt/expand/has_su" (root on) => 2 (don't hide); 0 = unset.
 * Only a non-app process (ldinit) latches the state, under its lock.
 * (Shipped as the function-static "res" inside ld_close_rootype(),
 * which gcc inlines into ld_skip_file — hence the kallsyms name
 * ld_close_rootype.res @ 0xffffffff8293ef50 in the shipped image.)
 */
static int __ld_close_rootype_res __asm__("ld_close_rootype.res");
static spinlock_t __ld_close_rootype_lock;

static int ld_close_rootype(const char *name, int uid)
{
	if (__ld_close_rootype_res == 0) {
		spin_lock(&__ld_close_rootype_lock);
		if (__ld_close_rootype_res == 0 && uid == -1) {
			if (!strcmp(name, "/mnt/expand/no_su"))
				__ld_close_rootype_res = 1;
			else if (!strcmp(name, "/mnt/expand/has_su"))
				__ld_close_rootype_res = 2;
		}
		spin_unlock(&__ld_close_rootype_lock);
	}
	return __ld_close_rootype_res;
}

static bool ld_is_subthread(void)
{
        struct task_struct *t = current;
        int tgid, pid;

        tgid = __task_pid_nr_ns(t, PIDTYPE_TGID, NULL);
        pid = __task_pid_nr_ns(t, PIDTYPE_PID, NULL);
        return tgid != pid;
}

static bool ld_kcfg_hide_for_pkg(struct NameInfo *node)
{
        char cmd[64];

        if (!node)
                return false;
        if (!ld_current_android_cmdline_cache(cmd, sizeof(cmd)))
                return false;
        for (int i = 0; i < 9; i++)
                if (!strcmp(cmd, g_whitelist[i]))
                        return false;   /* whitelisted: never hide */
        if (kcfg_check_pkg(cmd, node->ids, node->count)) {
                if (node->flag == 0)
                        return true;    /* hide for everyone in the group */
                return ld_is_subthread();       /* hide only in sub-threads */
        }
        return false;
}

bool ld_skip_file(const char *name, struct path *path)
{
        int uid = ld_current_android_uid();
        int state = ld_close_rootype(name, uid);
        size_t len;
        int i;
        char buf[512];
        char *p;

        if (state == 1) {
                len = strlen(name);
                if (len >= 3 && name[len - 3] == '/' &&
                    name[len - 2] == 's' && name[len - 1] == 'u') {
                        /* a su-suffixed path: hide unless it is a real su binary */
                        buf[sizeof(buf) - 1] = '\0';
                        p = d_path(path, buf, sizeof(buf) - 1);
                        if (!IS_ERR(p)) {
                                if (!strcmp(p, "/system/bin/su") &&
                                    !strcmp(p, "/system/xbin/su"))
                                        goto app_gate;  /* dead in practice */
                                return true;    /* HIDE */
                        }
                }
        }

app_gate:
        if (uid == -1)
                return false;
        /*
         * The kcfg-driven hiding only applies to paths under /data/, and
         * (for /data/ paths) only to the packages LDPlayer tracks:
         * g_whitelist[0..2] plus a few store packages.
         */
        if (!strncmp(name, "/data/", 6)) {
                if (!strstr(name, g_whitelist[0]) &&
                    !strstr(name, g_whitelist[1]) &&
                    !strstr(name, g_whitelist[2]) &&
                    !strstr(name, "com.google.android.") &&
                    !strstr(name, "LDAppStore") &&
                    !strstr(name, "ldAppStore") &&
                    !strstr(name, "com.android.googleinstaller"))
                        return false;
        }

        /* NameInfo: hide by basename */
        {
                char *base = strrchr(name, '/');

                if (base)
                        base++;
                else
                        base = (char *)name;
                if (ld_kcfg_hide_for_pkg(kcfg_getNameInfo(base)))
                        return true;
        }

        /* PathInfo: hide by d_path() prefix (only for names with a "." component) */
        if (path && name[0]) {
                for (i = 1; name[i]; i++) {
                        u16 w = *(const u16 *)&name[i - 1];

                        if (w == *(const u16 *)"./" || w == *(const u16 *)"/.") {
                                p = d_path(path, buf, sizeof(buf));
                                if (!IS_ERR(p)) {
                                        struct NameInfo *node = kcfg_getPathInfo(p);

                                        if (ld_kcfg_hide_for_pkg(node))
                                                return true;
                                } else {
                                        struct NameInfo *node = kcfg_getPathInfo(name);

                                        if (ld_kcfg_hide_for_pkg(node))
                                                return true;
                                }
                                break;
                        }
                }
        }

        /* SpecInfo: hide by full name */
        if (ld_kcfg_hide_for_pkg(kcfg_getSpecInfo(name)))
                return true;

        return false;
}
