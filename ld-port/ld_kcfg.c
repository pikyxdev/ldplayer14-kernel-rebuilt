// SPDX-License-Identifier: GPL-2.0
/*
 * fs/ld_kcfg.c — LDPlayer in-kernel "kcfg" subsystem (reconstructed).
 *
 * Function-level reconstruction of the LDPlayer 14 kernel addition
 * (shipped addresses 0xffffffff812868c0-0xffffffff812887e0, plus the
 * data objects g_dec_key / g_kcfg_switch / g_kcfg_jkchess_ios_switch
 * and the registry pointer at BSS 0xffffffff82941030).  The blob
 * arrives via a full write() to any path ending in "/kcfg_bin_231127"
 * (see the ksys_write hook in fs/read_write.c):
 *
 *   blob header:
 *     u32 header_crc   CRC32 (poly 0xEDB88320, init 0xFFFFFFFF,
 *                      final xor) over blob[4 .. len)
 *     u32 version      must equal KCFG_VERSION (231127)
 *     u32 off, count   pairs for the 14 phases, in registry order:
 *                      pkg, name, path, spec, elf, wtr, rdr, maps,
 *                      hmaps, stat, hopen, fstatat, statfs, faccessat
 *
 *   phase entry formats:
 *     pkg:  { u32 id; u32 name_len; name[name_len] (XOR); u8 pad }
 *     name/path/spec:
 *           { u32 len; key[len] (XOR); u8 pad; s8 flag; u32 n_ids;
 *             int ids[n] }
 *     elf:  { u32 n_triggers; int triggers[n]; u32 n_pkgs;
 *             int pkg_ids[m] }
 *     wtr / maps / hmaps / stat / hopen / fstatat / statfs /
 *     faccessat:
 *           { u32 len; key[len] (XOR); u8 pad; u32 n_ids; int ids[n] }
 *     rdr:  { u32 path_len; path[path_len] (XOR); u8 pad;
 *             u32 sig_len; sig[sig_len];
 *             u32 repl_len; repl[repl_len];
 *             u32 n_ids; int ids[n] }
 *
 * Encryption: byte-wise XOR with g_dec_key[i & 7]; g_dec_key is the
 * 8-byte ASCII string "@^%$#*()" (recovered from the shipped .data).
 * All rule-node strings point into the retained blob buffer, which is
 * why kcfg_init keeps it (kfree only on the error path).
 */
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/ld_kcfg.h>

static char g_dec_key[8] = { '@', '^', '%', '$', '#', '*', '(', ')' };

bool g_kcfg_switch = true;
bool g_kcfg_jkchess_ios_switch = true;

static struct kcfg_reg *g_kcfg;

static void kcfg_decrypt(char *data, u32 len)
{
        u32 i;

        for (i = 0; i < len; i++)
                data[i] ^= g_dec_key[i & 7];
}

/* bitwise CRC32, poly 0xEDB88320, init 0xFFFFFFFF, final complement */
static u32 kcfg_crc32(const char *data, u32 len)
{
        u32 crc = 0xFFFFFFFF;
        u32 i;

        for (i = 0; i < len; i++) {
                u32 b = data[i];
                u32 bit;

                for (bit = 0; bit < 8; bit++) {
                        u32 msb = (b ^ crc) & 1;

                        crc >>= 1;
                        if (msb)
                                crc ^= 0xEDB88320;
                        b >>= 1;
                }
        }
        return crc ^ 0xFFFFFFFF;
}

void set_kcfg_switch(bool on)
{
        g_kcfg_switch = on;
}

void kcfg_free_bin(struct kcfg_reg *reg)
{
        void *node;

        if (!reg)
                return;
        while ((node = reg->pkg)) {
                reg->pkg = ((struct PkgInfo *)node)->next;
                kfree(node);
        }
        while ((node = reg->name)) {
                reg->name = ((struct NameInfo *)node)->next;
                kfree(node);
        }
        while ((node = reg->path)) {
                reg->path = ((struct NameInfo *)node)->next;
                kfree(node);
        }
        while ((node = reg->spec)) {
                reg->spec = ((struct NameInfo *)node)->next;
                kfree(node);
        }
        while ((node = reg->elf)) {
                reg->elf = ((struct ElfInfo *)node)->next;
                kfree(node);
        }
        while ((node = reg->wtr)) {
                reg->wtr = ((struct WtrInfo *)node)->next;
                kfree(node);
        }
        while ((node = reg->rdr)) {
                reg->rdr = ((struct RdrInfo *)node)->next;
                kfree(node);
        }
        while ((node = reg->maps)) {
                reg->maps = ((struct WtrInfo *)node)->next;
                kfree(node);
        }
        while ((node = reg->hmaps)) {
                reg->hmaps = ((struct WtrInfo *)node)->next;
                kfree(node);
        }
        while ((node = reg->stat)) {
                reg->stat = ((struct WtrInfo *)node)->next;
                kfree(node);
        }
        while ((node = reg->hopen)) {
                reg->hopen = ((struct WtrInfo *)node)->next;
                kfree(node);
        }
        while ((node = reg->fstatat)) {
                reg->fstatat = ((struct WtrInfo *)node)->next;
                kfree(node);
        }
        while ((node = reg->statfs)) {
                reg->statfs = ((struct WtrInfo *)node)->next;
                kfree(node);
        }
        while ((node = reg->faccessat)) {
                reg->faccessat = ((struct WtrInfo *)node)->next;
                kfree(node);
        }
}

/*
 * Standard "flag" phase parse (name/path/spec): one NameInfo list.
 * { u32 len; key[len] (XOR); u8 pad; s8 flag; u32 n; int ids[n] }
 */
static struct NameInfo *kcfg_parse_flag_list(const char *buf, u32 *offp,
                                             u32 count, const char *tname,
                                             struct kcfg_reg *reg, int list)
{
        struct NameInfo *head = NULL, *tail = NULL;
        u32 off = *offp;
        int i;

        for (i = 0; i < (int)count; i++) {
                struct NameInfo *node = kmalloc(sizeof(*node), GFP_KERNEL);
                u32 len, n;

                if (!node) {
                        printk("kcfg kmalloc %s failed!!\n", tname);
                        return NULL;
                }
                len = *(u32 *)(buf + off);
                node->len = len;
                node->name = (char *)(buf + off + 4);
                kcfg_decrypt(node->name, len);
                node->flag = *(s8 *)(buf + off + 4 + len + 1);
                n = *(u32 *)(buf + off + 4 + len + 2);
                node->count = n;
                node->ids = (int *)(buf + off + 4 + len + 6);
                node->next = NULL;
                if (tail)
                        tail->next = node;
                else
                        head = node;
                tail = node;
                off += 4 + len + 1 + 1 + 4 + n * 4;     /* len + 10 + 4n */
        }
        *offp = off;
        (void)list;
        return head;
}

/*
 * Standard "no-flag" phase parse (wtr/maps/hmaps/stat/hopen/fstatat/
 * statfs/faccessat): one WtrInfo-shaped list.
 * { u32 len; key[len] (XOR); u8 pad; u32 n; int ids[n] }
 */
static struct WtrInfo *kcfg_parse_noflag_list(const char *buf, u32 *offp,
                                               u32 count, const char *tname,
                                               struct kcfg_reg *reg, int list)
{
        struct WtrInfo *head = NULL, *tail = NULL;
        u32 off = *offp;
        int i;

        for (i = 0; i < (int)count; i++) {
                struct WtrInfo *node = kmalloc(sizeof(*node), GFP_KERNEL);
                u32 len, n;

                if (!node) {
                        printk("kcfg kmalloc %s failed!!\n", tname);
                        return NULL;
                }
                len = *(u32 *)(buf + off);
                node->len = len;
                node->name = (char *)(buf + off + 4);
                kcfg_decrypt(node->name, len);
                n = *(u32 *)(buf + off + 4 + len + 1);
                node->count = n;
                node->ids = (int *)(buf + off + 4 + len + 5);
                node->next = NULL;
                if (tail)
                        tail->next = node;
                else
                        head = node;
                tail = node;
                off += 4 + len + 1 + 4 + n * 4;         /* len + 9 + 4n */
        }
        *offp = off;
        (void)list;
        return head;
}

void kcfg_init(const char *buf, int len)
{
        struct kcfg_reg *reg;
        u32 crc;
        int i;

        if (len > 4)
                crc = kcfg_crc32(buf + 4, len - 4);
        else
                crc = 0;
        if (crc != *(u32 *)buf) {
                printk("kcfg kcfg_init error: crc32 check failed, headerCrc:%u, fileCrc:%u\n",
                       *(u32 *)buf, crc);
                return;
        }
        if (*(u32 *)(buf + 4) != KCFG_VERSION) {
                printk("kcfg kcfg_init error: version mismatch cfgVersion:%d KCFG_VERSION:%d\n",
                       *(u32 *)(buf + 4), KCFG_VERSION);
                return;
        }

        reg = kmalloc(sizeof(*reg), GFP_KERNEL);
        if (!reg)
                return;
        memset(reg, 0, sizeof(*reg));

        /* phase 1: pkg (by-app-id list) */
        if (*(u32 *)(buf + 0x0c) > 0) {
                struct PkgInfo *head = NULL, *tail = NULL;
                u32 off = *(u32 *)(buf + 0x08);

                for (i = 0; i < (int)*(u32 *)(buf + 0x0c); i++) {
                        struct PkgInfo *node = kmalloc(sizeof(*node), GFP_KERNEL);
                        u32 name_len;

                        if (!node) {
                                printk("kcfg kmalloc %s failed!!\n", "PkgInfo*");
                                goto fail;
                        }
                        node->id = *(u32 *)(buf + off);
                        name_len = *(u32 *)(buf + off + 4);
                        node->len = name_len;
                        node->name = (char *)(buf + off + 8);
                        kcfg_decrypt(node->name, name_len);
                        node->next = NULL;
                        if (tail)
                                tail->next = node;
                        else
                                head = node;
                        tail = node;
                        off += name_len + 9;    /* 4 + 4 + name_len + pad(1) */
                }
                reg->pkg = head;
        }

        /* phases 2-4: name / path / spec (NameInfo, with flag byte) */
        {
                u32 off;
                struct NameInfo *head;

                off = *(u32 *)(buf + 0x10);
                head = kcfg_parse_flag_list(buf, &off, *(u32 *)(buf + 0x14),
                                            "NameInfo*", reg, 0);
                if (*(u32 *)(buf + 0x14) > 0 && !head)
                        goto fail;
                reg->name = head;

                off = *(u32 *)(buf + 0x18);
                head = kcfg_parse_flag_list(buf, &off, *(u32 *)(buf + 0x1c),
                                            "PathInfo*", reg, 1);
                if (*(u32 *)(buf + 0x1c) > 0 && !head)
                        goto fail;
                reg->path = head;

                off = *(u32 *)(buf + 0x20);
                head = kcfg_parse_flag_list(buf, &off, *(u32 *)(buf + 0x24),
                                            "SpecInfo*", reg, 2);
                if (*(u32 *)(buf + 0x24) > 0 && !head)
                        goto fail;
                reg->spec = head;
        }

        /* phase 5: elf (two int arrays, no key, no decrypt)
         * { u32 n_triggers; int triggers[n]; u32 n_pkgs; int pkg_ids[m] }
         */
        if (*(u32 *)(buf + 0x2c) > 0) {
                struct ElfInfo *head = NULL, *tail = NULL;
                u32 off = *(u32 *)(buf + 0x28);

                for (i = 0; i < (int)*(u32 *)(buf + 0x2c); i++) {
                        struct ElfInfo *node = kmalloc(sizeof(*node), GFP_KERNEL);
                        u32 n, m;

                        if (!node) {
                                printk("kcfg kmalloc %s failed!!\n", "ElfInfo*");
                                goto fail;
                        }
                        n = *(u32 *)(buf + off);
                        node->n_triggers = n;
                        node->triggers = (int *)(buf + off + 4);
                        m = *(u32 *)(buf + off + 4 + n * 4);
                        node->n_pkgs = m;
                        node->pkg_ids = (int *)(buf + off + 8 + n * 4);
                        node->next = NULL;
                        if (tail)
                                tail->next = node;
                        else
                                head = node;
                        tail = node;
                        off += 8 + n * 4 + m * 4;
                }
                reg->elf = head;
        }

        /* phase 6: wtr (no-flag) */
        {
                struct WtrInfo *head;
                u32 off = *(u32 *)(buf + 0x30);

                head = kcfg_parse_noflag_list(buf, &off, *(u32 *)(buf + 0x34),
                                              "WtrInfo*", reg, 5);
                if (*(u32 *)(buf + 0x34) > 0 && !head)
                        goto fail;
                reg->wtr = head;
        }

        /* phase 7: rdr (content-replacement rules, 0x48 nodes) */
        if (*(u32 *)(buf + 0x3c) > 0) {
                struct RdrInfo *head = NULL, *tail = NULL;
                u32 off = *(u32 *)(buf + 0x38);

                for (i = 0; i < (int)*(u32 *)(buf + 0x3c); i++) {
                        struct RdrInfo *node = kmalloc(sizeof(*node), GFP_KERNEL);
                        u32 path_len, sig_len, repl_len, n;

                        if (!node) {
                                printk("kcfg kmalloc %s failed!!\n", "RdrInfo*");
                                goto fail;
                        }
                        path_len = *(u32 *)(buf + off);
                        node->path_len = path_len;
                        node->path = (char *)(buf + off + 4);
                        kcfg_decrypt(node->path, path_len);
                        sig_len = *(u32 *)(buf + off + 5 + path_len);
                        node->sig_len = sig_len;
                        node->sig = (char *)(buf + off + 9 + path_len);
                        repl_len = *(u32 *)(buf + off + 9 + path_len + sig_len);
                        node->repl_len = repl_len;
                        node->repl = (char *)(buf + off + 13 + path_len + sig_len);
                        n = *(u32 *)(buf + off + 13 + path_len + sig_len + repl_len);
                        node->n_pkgs = n;
                        node->pkg_ids = (int *)(buf + off + 17 + path_len + sig_len + repl_len);
                        node->next = NULL;
                        if (tail)
                                tail->next = node;
                        else
                                head = node;
                        tail = node;
                        off += 17 + path_len + sig_len + repl_len + n * 4;
                }
                reg->rdr = head;
        }

        /* phases 8-14: maps / hmaps / stat / hopen / fstatat / statfs /
         * faccessat (no-flag shape, distinct type names in the original) */
        {
                struct WtrInfo *head;
                u32 off;

                off = *(u32 *)(buf + 0x40);
                head = kcfg_parse_noflag_list(buf, &off, *(u32 *)(buf + 0x44),
                                              "MapsInfo*", reg, 7);
                if (*(u32 *)(buf + 0x44) > 0 && !head)
                        goto fail;
                reg->maps = head;

                off = *(u32 *)(buf + 0x48);
                head = kcfg_parse_noflag_list(buf, &off, *(u32 *)(buf + 0x4c),
                                              "HMapsInfo*", reg, 8);
                if (*(u32 *)(buf + 0x4c) > 0 && !head)
                        goto fail;
                reg->hmaps = head;

                off = *(u32 *)(buf + 0x50);
                head = kcfg_parse_noflag_list(buf, &off, *(u32 *)(buf + 0x54),
                                              "StatInfo*", reg, 9);
                if (*(u32 *)(buf + 0x54) > 0 && !head)
                        goto fail;
                reg->stat = head;

                off = *(u32 *)(buf + 0x58);
                head = kcfg_parse_noflag_list(buf, &off, *(u32 *)(buf + 0x5c),
                                              "HOpenInfo*", reg, 10);
                if (*(u32 *)(buf + 0x5c) > 0 && !head)
                        goto fail;
                reg->hopen = head;

                off = *(u32 *)(buf + 0x60);
                head = kcfg_parse_noflag_list(buf, &off, *(u32 *)(buf + 0x64),
                                              "FstatatInfo*", reg, 11);
                if (*(u32 *)(buf + 0x64) > 0 && !head)
                        goto fail;
                reg->fstatat = head;

                off = *(u32 *)(buf + 0x68);
                head = kcfg_parse_noflag_list(buf, &off, *(u32 *)(buf + 0x6c),
                                              "StatfsInfo*", reg, 12);
                if (*(u32 *)(buf + 0x6c) > 0 && !head)
                        goto fail;
                reg->statfs = head;

                off = *(u32 *)(buf + 0x70);
                head = kcfg_parse_noflag_list(buf, &off, *(u32 *)(buf + 0x74),
                                              "FaccessatInfo*", reg, 13);
                if (*(u32 *)(buf + 0x74) > 0 && !head)
                        goto fail;
                reg->faccessat = head;
        }

        printk("kcfg kcfg_init finish\n");
        g_kcfg = reg;           /* publish only after full parse */
        return;

fail:
        kcfg_free_bin(reg);
        kfree(reg);
        kfree(buf);
}

/* ---- lookups (walk the 14 registry lists, all gated by g_kcfg_switch) ---- */

bool kcfg_check_pkg(const char *pkg_name, const int *ids, int count)
{
        struct kcfg_reg *reg = g_kcfg;
        struct PkgInfo *p;
        int i;

        if (count <= 0)
                return false;
        if (!g_kcfg_switch)
                return false;
        for (i = 0; i < count; i++) {
                if (ids[i] == 0)
                        return true;
                if (!reg)
                        continue;
                for (p = reg->pkg; p; p = p->next)
                        if (p->id == ids[i] && !strcmp(p->name, pkg_name))
                                return true;
        }
        return false;
}

struct PkgInfo *kcfg_getPkgInfo(int id)
{
        struct PkgInfo *p;

        if (!g_kcfg_switch || !g_kcfg)
                return NULL;
        for (p = g_kcfg->pkg; p; p = p->next)
                if (p->id == id)
                        return p;
        return NULL;
}

struct NameInfo *kcfg_getNameInfo(const char *name)
{
        struct NameInfo *p;

        if (!g_kcfg_switch || !g_kcfg)
                return NULL;
        for (p = g_kcfg->name; p; p = p->next)
                if (!strcmp(p->name, name))
                        return p;
        return NULL;
}

struct NameInfo *kcfg_getPathInfo(const char *path)
{
        struct NameInfo *p;

        if (!g_kcfg_switch || !g_kcfg)
                return NULL;
        for (p = g_kcfg->path; p; p = p->next)
                if (!strncmp(path, p->name, p->len))
                        return p;
        return NULL;
}

struct NameInfo *kcfg_getSpecInfo(const char *name)
{
        struct NameInfo *p;

        if (!g_kcfg_switch || !g_kcfg)
                return NULL;
        for (p = g_kcfg->spec; p; p = p->next)
                if (!strcmp(p->name, name))
                        return p;
        return NULL;
}

struct ElfInfo *kcfg_getElfInfo(int key)
{
        struct ElfInfo *p;

        if (!g_kcfg_switch || !g_kcfg)
                return NULL;
        for (p = g_kcfg->elf; p; p = p->next) {
                u32 i;

                if (p->n_triggers <= 0)
                        continue;
                for (i = 0; i < p->n_triggers; i++)
                        if (p->triggers[i] == key)
                                return p;
        }
        return NULL;
}

struct WtrInfo *kcfg_getWtrInfo(const char *path)
{
        struct WtrInfo *p;

        if (!g_kcfg_switch || !g_kcfg)
                return NULL;
        for (p = g_kcfg->wtr; p; p = p->next)
                if (!strcmp(p->name, path))
                        return p;
        return NULL;
}

struct RdrInfo *kcfg_getRdrInfo(const char *buf, int len)
{
        struct RdrInfo *p;

        if (!g_kcfg_switch || !g_kcfg)
                return NULL;
        for (p = g_kcfg->rdr; p; p = p->next)
                if (p->sig_len == (u32)len &&
                    !bcmp(buf, p->sig, len))
                        return p;
        return NULL;
}

struct WtrInfo *kcfg_getMapsInfo(const char *name)
{
        struct WtrInfo *p;

        if (!g_kcfg_switch || !g_kcfg)
                return NULL;
        for (p = g_kcfg->maps; p; p = p->next)
                if (strstr(name, p->name))
                        return p;
        return NULL;
}

struct WtrInfo *kcfg_getHMapsInfo(const char *name)
{
        struct WtrInfo *p;

        if (!g_kcfg_switch || !g_kcfg)
                return NULL;
        for (p = g_kcfg->hmaps; p; p = p->next)
                if (strstr(name, p->name))
                        return p;
        return NULL;
}

struct WtrInfo *kcfg_getStatInfo(const char *name)
{
        struct WtrInfo *p;

        if (!g_kcfg_switch || !g_kcfg)
                return NULL;
        for (p = g_kcfg->stat; p; p = p->next)
                if (!strcmp(p->name, name))
                        return p;
        return NULL;
}

struct WtrInfo *kcfg_getHOpenInfo(const char *name)
{
        struct WtrInfo *p;

        if (!g_kcfg_switch || !g_kcfg)
                return NULL;
        for (p = g_kcfg->hopen; p; p = p->next)
                if (!strcmp(p->name, name))
                        return p;
        return NULL;
}

struct WtrInfo *kcfg_getFstatatInfo(const char *path)
{
        struct WtrInfo *p;

        if (!g_kcfg_switch || !g_kcfg)
                return NULL;
        for (p = g_kcfg->fstatat; p; p = p->next)
                if (!strcmp(p->name, path))
                        return p;
        return NULL;
}

struct WtrInfo *kcfg_getStatfsInfo(const char *path)
{
        struct WtrInfo *p;

        if (!g_kcfg_switch || !g_kcfg)
                return NULL;
        for (p = g_kcfg->statfs; p; p = p->next)
                if (!strcmp(p->name, path))
                        return p;
        return NULL;
}

struct WtrInfo *kcfg_getFaccessatInfo(const char *path)
{
        struct WtrInfo *p;

        if (!g_kcfg_switch || !g_kcfg)
                return NULL;
        for (p = g_kcfg->faccessat; p; p = p->next)
                if (!strcmp(p->name, path))
                        return p;
        return NULL;
}
