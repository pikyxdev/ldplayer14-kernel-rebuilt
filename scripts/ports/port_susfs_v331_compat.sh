#!/bin/bash
# SuSFS port, phase 2: the compatibility layer.
#
# The susfs4ksu base patch (50_add_susfs_in_gki-android14-5.15.patch) hooks
# fs/exec.c, fs/stat.c, fs/open.c, fs/read_write.c, kernel/sys.c,
# drivers/input/input.c and security/selinux/{hooks.c,selinuxfs.c} with calls
# into "KSU-side" symbols as they exist in the susfs4ksu variant's kernel tree.
# v3.3.1 has a different hook architecture (syscall-table patching via
# ksu_syscall_table_hook + LSM hooks + kprobes), so:
#
#  - fs/exec.c, fs/stat.c, fs/open.c, kernel/sys.c entries -> inert no-ops
#    (v3.3.1 hooks execve(59)/execveat(322)/newfstatat(262)/faccessat(269)/
#     setresuid(117) at the syscall-table level, and read/fstat for the
#     init-rc proxy too - both paths would be redundant with the fs sites)
#  - drivers/input/input.c entry -> inert key (v3.3.1 uses an input_event
#    kprobe; enabling both would double-count the safe-mode button presses)
#  - selinuxfs/hooks entries -> REAL: v3.3.1 already implements the fake
#    enforcing status in feature/selinux_hide.c; we only de-static the
#    symbols so the base-patched selinuxfs.c can link against them
#  - sucompat enable flag -> converted from bool to static key (the base
#    patch does static_branch() on it at 3 fs sites)
set -euo pipefail

KSU_DST=/home/z/my-project/work/ack/drivers/kernelsu
cd "$KSU_DST"

echo "== [1/4] susfs_compat.c: inert shims for the base patch's fs-level hooks =="
cat > susfs_compat.c <<'EOF'
// SPDX-License-Identifier: GPL-2.0
/*
 * susfs4ksu compatibility layer for the KernelSU v3.3.1 layout.
 *
 * The susfs4ksu base kernel patch calls into KernelSU at several fs-level
 * sites (fs/exec.c, fs/stat.c, fs/open.c, fs/read_write.c, kernel/sys.c,
 * drivers/input/input.c). In the susfs4ksu variant those entries are the
 * ONLY hooks (the variant drops v3.3.1's syscall-table patching). On the
 * v3.3.1 layout the same syscall family is already hooked through v3.3.1's
 * own architecture (ksu_syscall_table_hook + ksu_hook_execve/execveat/
 * newfstatat/faccessat/setresuid, LSM hooks, and the read/fstat hooks of the
 * init-rc proxy), so the fs-level entries below are intentionally inert:
 * making them live would double-handle every call.
 */
#include <linux/static_key.h>
#include <linux/types.h>

struct user_arg_ptr; /* opaque - defined locally in fs/exec.c */

/*
 * init-rc proxy keys: v3.3.1 performs the proxy via __NR_read/__NR_fstat
 * syscall-table hooks, so the fs-level copies stay disabled forever.
 */
DEFINE_STATIC_KEY_FALSE(ksu_is_init_rc_hook_enabled);

/*
 * input hook key: v3.3.1 hooks input events with an input_event kprobe
 * (see runtime/ksud_integration.c); enabling the fs/input.c site as well
 * would double-count the VOLUMEDOWN safe-mode presses.
 */
DEFINE_STATIC_KEY_FALSE(ksu_is_input_hook_enabled);

void ksu_handle_sys_read(unsigned int fd)
{
    /* covered by v3.3.1's __NR_read syscall-table hook */
}

void ksu_handle_vfs_fstat(int fd, loff_t *kstat_size_ptr)
{
    /* covered by v3.3.1's __NR_fstat syscall-table hook */
}

int ksu_handle_execveat(int *fd, struct filename **filename_ptr, void *argv,
                        void *envp, int *flags)
{
    /* covered by v3.3.1's execveat(322) hook */
    return 0;
}

int ksu_handle_execveat_sucompat(int *fd, struct filename **filename_ptr,
                                 void *argv, void *envp, int *flags)
{
    /* covered by v3.3.1's sucompat execve/execveat hooks */
    return 0;
}

int ksu_handle_post_execveat_sucompat(int *fd, struct filename **filename_ptr,
                                      void *argv, void *envp, int *flags,
                                      int *retval)
{
    return 0;
}

int ksu_setup_preinit_file(struct filename **filename_ptr,
                          struct user_arg_ptr *argv_user)
{
    return 0; /* no preinit subsystem in v3.3.1 */
}

int ksu_preinit_handle_post_execveat(int *fd, struct filename **filename_ptr,
                                     void *argv_user, void *envp_user,
                                     int *flags, int *retval, int *preinit_fd)
{
    return 0; /* no preinit subsystem in v3.3.1 */
}

int ksu_handle_stat(int *dfd, struct filename **filename, int *flags)
{
    /* covered by v3.3.1's newfstatat(262) hook */
    return 0;
}

int ksu_handle_faccessat(int *dfd, struct filename **filename, int *mode,
                        int *__unused_flags)
{
    /* covered by v3.3.1's faccessat(269) hook */
    return 0;
}

int ksu_handle_setresuid(uid_t ruid, uid_t euid, uid_t suid)
{
    /* covered by v3.3.1's setresuid(117) hook */
    return 0;
}
EOF

echo "== [2/4] Kbuild: build susfs_compat.o =="
python3 - <<'PY'
p = "Kbuild"
s = open(p).read()
a = "kernelsu-objs += supercall/supercall.o\n"
assert s.count(a) == 1
s = s.replace(a, a + """
ifeq ($(CONFIG_KSU_SUSFS),y)
kernelsu-objs += susfs_compat.o
endif
""")
open(p, "w").write(s)
print("   ok")
PY

echo "== [3/4] sucompat enable flag: bool -> static key (3 fs sites static_branch on it) =="
python3 - <<'PY'
# sucompat.c
p = "feature/sucompat.c"
s = open(p).read()
a = "bool ksu_su_compat_enabled __read_mostly = true;\n"
assert s.count(a) == 1, "sucompat def anchor"
s = s.replace(a, "DEFINE_STATIC_KEY_TRUE(ksu_su_compat_enabled);\n")
b = "*value = ksu_su_compat_enabled ? 1 : 0;\n"
assert s.count(b) == 1, "sucompat get anchor"
s = s.replace(b, "*value = static_key_enabled(&ksu_su_compat_enabled) ? 1 : 0;\n")
c = "ksu_su_compat_enabled = enable;\n"
assert s.count(c) == 1, "sucompat set anchor"
s = s.replace(c, """if (enable)
        static_branch_enable(&ksu_su_compat_enabled);
    else
        static_branch_disable(&ksu_su_compat_enabled);
""")
open(p, "w").write(s)

# sucompat.h
p = "feature/sucompat.h"
s = open(p).read()
a = "extern bool ksu_su_compat_enabled;\n"
assert s.count(a) == 1, "sucompat.h anchor"
s = s.replace(a, "#include <linux/static_key.h>\nextern struct static_key_true ksu_su_compat_enabled;\n")
open(p, "w").write(s)

# syscall_event_bridge.c (reader)
p = "hook/syscall_event_bridge.c"
s = open(p).read()
n = s.count("ksu_su_compat_enabled")
assert n >= 3, "bridge anchor count"
s = s.replace("if (!ksu_su_compat_enabled)", "if (!static_key_enabled(&ksu_su_compat_enabled))")
s = s.replace("else if (ksu_su_compat_enabled)", "else if (static_key_enabled(&ksu_su_compat_enabled))")
open(p, "w").write(s)
print("   ok")
PY

echo "== [4/4] selinux_hide.c: de-static the symbols the base patch links against =="
python3 - <<'PY'
p = "feature/selinux_hide.c"
s = open(p).read()
pairs = [
    ("static bool ksu_selinux_hide_enabled __read_mostly = false;", "bool ksu_selinux_hide_enabled __read_mostly = false;"),
    ("static bool ksu_selinux_hide_running __read_mostly = false;", "bool ksu_selinux_hide_running __read_mostly = false;"),
    ("static DEFINE_STATIC_KEY_FALSE(fake_status_initialize_key);", "DEFINE_STATIC_KEY_FALSE(fake_status_initialize_key);"),
    ("static struct page *fake_status = NULL;", "struct page *fake_status = NULL;"),
    ("static void initialize_fake_status()", "void initialize_fake_status(void)"),
]
for old, new in pairs:
    assert s.count(old) == 1, f"selinux_hide anchor: {old!r}"
    s = s.replace(old, new)
open(p, "w").write(s)
print("   ok")
PY

echo "COMPAT LAYER DONE"
