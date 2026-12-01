/* SPDX-License-Identifier: GPL-2.0 */
/*
 * include/linux/ld_kcfg.h — LDPlayer kcfg/ld_* delta (reconstructed).
 *
 * Function-level reconstruction of the LDPlayer 14 kernel additions
 * (Linux 5.15.178+, KernelSU 32680-5): the in-kernel "kcfg" per-app
 * config/spoofing subsystem, the ld_* helpers (uid/cmdline cache,
 * ld_skip_file su-wall, mm reclaim family) and their hook points.
 * See LDPlayer14_KernelSU_RE_Dossier.md (§5.2, §6, §7.2) for the
 * binary evidence.  Not present in upstream kernels.
 *
 * Node layouts below reproduce the offsets verified in the shipped
 * vmlinux (0xffffffff812868c0-0xffffffff812887e0 region):
 *   PkgInfo   0x18 {id, len, name, next}
 *   NameInfo  0x28 {len, name, flag(s8), count, ids, next}  (name/path/spec)
 *   ElfInfo   0x28 {n_triggers, triggers, n_pkgs, pkg_ids, next}
 *   WtrInfo   0x28 {len, name, count, ids, next}  (wtr/maps/hmaps/stat/
 *              hopen/fstatat/statfs/faccessat share this shape)
 *   RdrInfo   0x48 {path_len, path, sig_len, sig, repl_len, repl,
 *                   n_pkgs, pkg_ids, next}
 */
#ifndef _LINUX_LD_KCFG_H
#define _LINUX_LD_KCFG_H

#include <linux/types.h>
#include <linux/gfp.h>

struct path;
struct zonelist;
struct mem_cgroup;

/* ---- LDPlayer kcfg blob delivery ---- */
#define KCFG_VERSION            231127  /* blob version, matches "kcfg_bin_231127" */
#define KCFG_SUFFIX             "kcfg_bin_231127"

/* registry: 14 list heads, kmalloc(0x70), published after full parse */
struct kcfg_reg {
        struct PkgInfo  *pkg;           /* +0x00 by-app-id list */
        struct NameInfo *name;          /* +0x08 */
        struct NameInfo *path;          /* +0x10 */
        struct NameInfo *spec;          /* +0x18 */
        struct ElfInfo  *elf;           /* +0x20 */
        struct WtrInfo  *wtr;           /* +0x28 */
        struct RdrInfo  *rdr;           /* +0x30 */
        struct WtrInfo  *maps;          /* +0x38 */
        struct WtrInfo  *hmaps;         /* +0x40 */
        struct WtrInfo  *stat;          /* +0x48 */
        struct WtrInfo  *hopen;         /* +0x50 */
        struct WtrInfo  *fstatat;       /* +0x58 */
        struct WtrInfo  *statfs;        /* +0x60 */
        struct WtrInfo  *faccessat;     /* +0x68 */
};

struct PkgInfo {                        /* 0x18 */
        int             id;             /* +0x00 */
        u32             len;            /* +0x04 */
        char            *name;          /* +0x08 */
        struct PkgInfo  *next;          /* +0x10 */
};

struct NameInfo {                       /* 0x28, with flag byte */
        u32             len;            /* +0x00 */
        char            *name;          /* +0x08 */
        s8              flag;           /* +0x10 */
        u32             count;          /* +0x14 */
        int             *ids;           /* +0x18 */
        struct NameInfo *next;          /* +0x20 */
};

struct ElfInfo {                        /* 0x28 */
        u32             n_triggers;     /* +0x00 */
        int             *triggers;      /* +0x08 */
        u32             n_pkgs;         /* +0x10 */
        int             *pkg_ids;       /* +0x18 */
        struct ElfInfo  *next;          /* +0x20 */
};

struct WtrInfo {                        /* 0x28, no flag byte */
        u32             len;            /* +0x00 */
        char            *name;          /* +0x08 */
        u32             count;          /* +0x10 */
        int             *ids;           /* +0x18 */
        struct WtrInfo  *next;          /* +0x20 */
};

struct RdrInfo {                        /* 0x48 */
        u32             path_len;       /* +0x00 */
        char            *path;          /* +0x08 */
        u32             sig_len;                /* +0x10 */
        char            *sig;           /* +0x18 */
        u32             repl_len;               /* +0x20 */
        char            *repl;          /* +0x28 */
        u32             n_pkgs;         /* +0x30 */
        int             *pkg_ids;       /* +0x38 */
        struct RdrInfo  *next;          /* +0x40 */
};

void kcfg_init(const char *buf, int len);
void kcfg_free_bin(struct kcfg_reg *reg);
void set_kcfg_switch(bool on);
bool kcfg_check_pkg(const char *pkg_name, const int *ids, int count);

struct PkgInfo  *kcfg_getPkgInfo(int id);
struct NameInfo *kcfg_getNameInfo(const char *name);
struct NameInfo *kcfg_getPathInfo(const char *path);
struct NameInfo *kcfg_getSpecInfo(const char *name);
struct ElfInfo  *kcfg_getElfInfo(int key);
struct WtrInfo  *kcfg_getWtrInfo(const char *path);
struct RdrInfo  *kcfg_getRdrInfo(const char *buf, int len);
struct WtrInfo  *kcfg_getMapsInfo(const char *name);
struct WtrInfo  *kcfg_getHMapsInfo(const char *name);
struct WtrInfo  *kcfg_getStatInfo(const char *name);
struct WtrInfo  *kcfg_getHOpenInfo(const char *name);
struct WtrInfo  *kcfg_getFstatatInfo(const char *path);
struct WtrInfo  *kcfg_getStatfsInfo(const char *path);
struct WtrInfo  *kcfg_getFaccessatInfo(const char *path);

extern bool g_kcfg_switch;                      /* "stat kcfg_on/kcfg_off" toggles this */
extern const char *g_whitelist[9];              /* LDPlayer protected packages */
extern bool g_kcfg_jkchess_ios_switch;          /* do_faccessat() magic names toggle this */

/* ---- ld_* helpers (fs/ld_file.c) ---- */
int ld_get_android_app_uid(void);
int ld_current_android_uid(void);
char *ld_current_android_cmdline_cache(char *buf, int len);
bool ld_update_android_cmdline_cache(int uid, const char *cmd, bool whitelisted);
bool ld_skip_file(const char *name, struct path *path);

/* ---- mm reclaim hooks (mm/ld_mmworker.c) ---- */
long ld_current_file_cache_pages(void);
unsigned long ld_get_cache_limit(void);
bool ld_skip_free_cache(void);
void ld_async_reclaim(gfp_t gfp);
unsigned long ld_try_to_free_pages(struct zonelist *zonelist, int order,
                                   gfp_t gfp_mask, nodemask_t *nodemask,
                                   unsigned long nr_to_reclaim);
unsigned long ld_try_to_free_mem_cgroup_pages(struct mem_cgroup *memcg,
                                              unsigned long nr_pages,
                                              gfp_t gfp_mask,
                                              unsigned int priority);

#endif /* _LINUX_LD_KCFG_H */
