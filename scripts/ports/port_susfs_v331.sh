#!/bin/bash
# Refine the SuSFS port to the KernelSU v3.3.1 layout.
#
# Context: susfs4ksu's 10_enable_susfs_for_ksu.patch (gki-android14-5.15 branch)
# was written against a DIFFERENT KernelSU variant (preinit/, filename-ptr hook
# signatures, static keys, no syscall_hook_manager). Applied raw to v3.3.1, it
# breaks the build. This script constructs the v3.3.1-faithful port:
#   - keeps files whose applied delta is purely susfs (Kconfig, Makefile,
#     selinux/{selinux.c,selinux.h,sepolicy.c}, manager/pkg_observer.c)
#   - restores every variant-contaminated file to pristine v3.3.1
#   - re-applies the fork marker (KSU_VERSION=32680-5)
#   - surgically applies the susfs deltas onto v3.3.1's own structure:
#       core/init.c            -> susfs_init()
#       hook/setuid_hook.c     -> zygote umount marks + extra works
#       selinux/rules.c        -> susfs_set_batch_sid()
#       supercall/dispatch.c    -> ksu_handle_sys_reboot() (SUSFS_MAGIC switch)
#                                  + no_su check in KSU_MARK_GET
set -euo pipefail

ACK=/home/z/my-project/work/ack
KSU_DST=$ACK/drivers/kernelsu
PRISTINE=/home/z/my-project/work/kernelsu-v331/kernel

cd "$KSU_DST"

echo "== [1/4] restore variant-contaminated files to pristine v3.3.1 =="
# (files whose applied delta contains variant plumbing; pure-susfs keepers excluded)
RESTORE=(
  "Kbuild"
  "include/ksu.h"
  "core/init.c"
  "hook/setuid_hook.c"
  "hook/setuid_hook.h"
  "feature/sucompat.c"
  "feature/sucompat.h"
  "feature/adb_root.c"
  "feature/adb_root.h"
  "feature/kernel_umount.c"
  "feature/selinux_hide.c"
  "policy/allowlist.c"
  "policy/feature.h"
  "policy/app_profile.c"
  "policy/app_profile.h"
  "runtime/ksud_integration.c"
  "runtime/ksud.h"
  "runtime/boot_event.c"
  "sulog/event.c"
  "sulog/event.h"
  "supercall/supercall.c"
  "supercall/supercall.h"
  "supercall/dispatch.c"
  "selinux/rules.c"
)
for f in "${RESTORE[@]}"; do
    cp "$PRISTINE/$f" "$f"
done
# re-apply the LDPlayer fork marker on the restored Kbuild
sed -i 's/ccflags-y += -DKSU_VERSION=16/ccflags-y += -DKSU_VERSION=32680-5/' Kbuild
grep -q "KSU_VERSION=32680-5" Kbuild
# clean patch droppings
find . -name "*.rej" -delete
find . -name "*.orig" -delete
echo "   restored ${#RESTORE[@]} files; marker re-applied"

echo "== [2/4] core/init.c: susfs_init() after ksu_syscall_hook_init() =="
python3 - <<'PY'
p = "core/init.c"
s = open(p).read()
anchor = "    ksu_init_symbol_resolver();\n    ksu_syscall_hook_init();\n"
repl = anchor + """
#ifdef CONFIG_KSU_SUSFS
    susfs_init();
#endif // #ifdef CONFIG_KSU_SUSFS
"""
assert s.count(anchor) == 1, "init anchor"
s = s.replace(anchor, repl)
# include: after the last ksu include block marker
inc_anchor = '#include "infra/symbol_resolver.h"\n'
assert s.count(inc_anchor) == 1, "include anchor"
s = s.replace(inc_anchor, inc_anchor + "#include <linux/susfs.h>\n")
open(p, "w").write(s)
print("   ok")
PY

echo "== [3/4] hook/setuid_hook.c: zygote marks + extra susfs works =="
python3 - <<'PY'
p = "hook/setuid_hook.c"
s = open(p).read()

# 1) includes + helpers after the last include
inc = '#include "feature/kernel_umount.h"\n'
assert s.count(inc) == 1
s = s.replace(inc, inc + """
#ifdef CONFIG_KSU_SUSFS
#include <linux/susfs.h>
#include <linux/workqueue.h>
extern struct work_struct susfs_extra_works;
static inline void ksu_handle_extra_susfs_work(void)
{
    if (work_pending(&susfs_extra_works))
        return;
    schedule_work(&susfs_extra_works);
}
#endif // #ifdef CONFIG_KSU_SUSFS
""")

# 2) function body: keep v3.3.1 logic, add susfs marks
body = """int ksu_handle_setresuid(uid_t old_uid, uid_t new_uid)
{
    // we rely on the fact that zygote always call setresuid(3) with same uids

    pr_info("handle_setresuid from %d to %d\\n", old_uid, new_uid);

    if (unlikely(is_uid_manager(new_uid))) {
        spin_lock_irq(&current->sighand->siglock);
        ksu_seccomp_allow_cache(current->seccomp.filter, __NR_reboot);
        ksu_set_task_tracepoint_flag(current);
        spin_unlock_irq(&current->sighand->siglock);

        pr_info("install fd for manager: %d\\n", new_uid);
        ksu_install_fd();
        return 0;
    }

#ifdef CONFIG_KSU_SUSFS
    // susfs: isolated services are always umounted and never su
    if (unlikely(is_isolated_process(new_uid))) {
        susfs_set_current_proc_no_su();
        susfs_set_current_proc_umounted();
        // Handle kernel umount
        ksu_handle_umount(old_uid, new_uid);
        // Handle extra susfs work
        ksu_handle_extra_susfs_work();
        return 0;
    }

    // susfs: umounted normal apps are marked no-su
    if (likely(is_appuid(new_uid) && ksu_uid_should_umount(new_uid))) {
        susfs_set_current_proc_no_su();
        susfs_set_current_proc_umounted();
        if (susfs_is_current_zygote_next_domain())
            susfs_set_current_proc_umounted_for_zygote_next();
    }
#endif

    if (ksu_is_allow_uid_for_current(new_uid)) {
        if (current->seccomp.mode == SECCOMP_MODE_FILTER && current->seccomp.filter) {
            spin_lock_irq(&current->sighand->siglock);
            ksu_seccomp_allow_cache(current->seccomp.filter, __NR_reboot);
            spin_unlock_irq(&current->sighand->siglock);
        }
        ksu_set_task_tracepoint_flag(current);
    } else {
        ksu_clear_task_tracepoint_flag_if_needed(current);
#ifdef CONFIG_KSU_SUSFS
        // susfs: root not allowed -> no su
        susfs_set_current_proc_no_su();
#endif
    }

    // Handle kernel umount
    ksu_handle_umount(old_uid, new_uid);

#ifdef CONFIG_KSU_SUSFS
    // Handle extra susfs work
    ksu_handle_extra_susfs_work();
#endif

    return 0;
}
"""
start = s.index("int ksu_handle_setresuid(")
end = s.index("\n}\n", start) + len("\n}\n")
s = s[:start] + body + s[end:]
open(p, "w").write(s)
print("   ok")
PY

echo "== [4/4] selinux/rules.c + supercall/dispatch.c =="
python3 - <<'PY'
# --- rules.c: susfs_set_batch_sid() after reset_avc_cache ---
p = "selinux/rules.c"
s = open(p).read()
a = '#include "linux/rcupdate.h"\n'
assert s.count(a) == 1, "rules include anchor"
s = s.replace(a, a + """
#ifdef CONFIG_KSU_SUSFS
extern void susfs_set_batch_sid(void);
#endif
""")
b = """    synchronize_rcu();
    ksu_destroy_sepolicy(old_pol);

    reset_avc_cache();
out_unlock:"""
assert s.count(b) == 1, "reset_avc_cache anchor"
s = s.replace(b, """    synchronize_rcu();
    ksu_destroy_sepolicy(old_pol);

    reset_avc_cache();
#ifdef CONFIG_KSU_SUSFS
    susfs_set_batch_sid();
#endif
out_unlock:""")
open(p, "w").write(s)

# --- dispatch.c: susfs.h include ---
p = "supercall/dispatch.c"
s = open(p).read()
a = '#include "sulog/event.h"\n'
assert s.count(a) == 1, "dispatch include anchor"
s = s.replace(a, a + "#include <linux/susfs.h>\n")

# --- dispatch.c: ksu_handle_sys_reboot() (SUSFS_MAGIC switch), v3.3.1-faithful ---
fn = """
#ifdef CONFIG_KSU_SUSFS
// susfs supercall entry; called from the reboot syscall body (see fs/../kernel/reboot.c
// patched by 50_add_susfs_in_gki-android14-5.15.patch).
int ksu_handle_sys_reboot(int magic1, int magic2, unsigned int cmd, void __user **arg)
{
    if (magic1 != KSU_INSTALL_MAGIC1)
        return -EINVAL;

    // If magic2 is susfs and current process is root
    if (magic2 == SUSFS_MAGIC && current_uid().val == 0) {
        switch (cmd) {
#ifdef CONFIG_KSU_SUSFS_SUS_PATH
        case CMD_SUSFS_ADD_SUS_PATH:
            susfs_add_sus_path(arg);
            return 0;
        case CMD_SUSFS_ADD_SUS_PATH_LOOP:
            susfs_add_sus_path_loop(arg);
            return 0;
        case CMD_SUSFS_SET_SUS_PATH_UID_FILTER:
            susfs_set_sus_path_uid_filter(arg);
            return 0;
#endif // #ifdef CONFIG_KSU_SUSFS_SUS_PATH
#ifdef CONFIG_KSU_SUSFS_SUS_MOUNT
        case CMD_SUSFS_HIDE_SUS_MNTS_FOR_NON_SU_PROCS:
            susfs_set_hide_sus_mnts_for_non_su_procs(arg);
            return 0;
#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MOUNT
#ifdef CONFIG_KSU_SUSFS_SUS_KSTAT
        case CMD_SUSFS_ADD_SUS_KSTAT:
        case CMD_SUSFS_ADD_SUS_KSTAT_STATICALLY:
            susfs_add_sus_kstat(arg);
            return 0;
        case CMD_SUSFS_UPDATE_SUS_KSTAT:
            susfs_update_sus_kstat(arg);
            return 0;
#endif // #ifdef CONFIG_KSU_SUSFS_SUS_KSTAT
#ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME
        case CMD_SUSFS_SET_UNAME:
            susfs_set_uname(arg);
            return 0;
#endif // #ifdef CONFIG_KSU_SUSFS_SPOOF_UNAME
#ifdef CONFIG_KSU_SUSFS_ENABLE_LOG
        case CMD_SUSFS_ENABLE_LOG:
            susfs_enable_log(arg);
            return 0;
#endif // #ifdef CONFIG_KSU_SUSFS_ENABLE_LOG
#ifdef CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG
        case CMD_SUSFS_SET_CMDLINE_OR_BOOTCONFIG:
            susfs_set_cmdline_or_bootconfig(arg);
            return 0;
#endif // #ifdef CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG
#ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT
        case CMD_SUSFS_ADD_OPEN_REDIRECT:
            susfs_add_open_redirect(arg);
            return 0;
#endif // #ifdef CONFIG_KSU_SUSFS_OPEN_REDIRECT
#ifdef CONFIG_KSU_SUSFS_SUS_MAP
        case CMD_SUSFS_ADD_SUS_MAP:
            susfs_add_sus_map(arg);
            return 0;
#endif // #ifdef CONFIG_KSU_SUSFS_SUS_MAP
#ifdef CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER
        case CMD_SUSFS_SET_PRIORITY_UID_FILTER:
            susfs_set_priority_uid_filter(arg);
            return 0;
#endif // #ifdef CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER
        case CMD_SUSFS_ENABLE_AVC_LOG_SPOOFING:
            susfs_set_avc_log_spoofing(arg);
            return 0;
        case CMD_SUSFS_SHOW_ENABLED_FEATURES:
            susfs_get_enabled_features(arg);
            return 0;
        case CMD_SUSFS_SHOW_VARIANT:
            susfs_show_variant(arg);
            return 0;
        case CMD_SUSFS_SHOW_VERSION:
            susfs_show_version(arg);
            return 0;
        default:
            return -EINVAL;
        }
    }

    return -EINVAL;
}
EXPORT_SYMBOL(ksu_handle_sys_reboot);
#endif // #ifdef CONFIG_KSU_SUSFS

"""
anchor = "static int do_disable_escape_to_root(void __user *arg)\n"
assert s.count(anchor) == 1, "dispatch fn anchor"
s = s.replace(anchor, fn + anchor)

# --- dispatch.c: do_manage_mark KSU_MARK_GET -> honor susfs no-su mark ---
m = """    case KSU_MARK_GET: {
        // Get task mark status
        ret = ksu_get_task_mark(cmd.pid);
        if (ret < 0) {
            pr_err("manage_mark: get failed for pid %d: %d\\n", cmd.pid, ret);
            return ret;
        }
        cmd.result = (u32)ret;
        break;
    }"""
assert s.count(m) == 1, "manage_mark anchor"
s = s.replace(m, """    case KSU_MARK_GET: {
        // Get task mark status
        ret = ksu_get_task_mark(cmd.pid);
        if (ret < 0) {
            pr_err("manage_mark: get failed for pid %d: %d\\n", cmd.pid, ret);
            return ret;
        }
#ifdef CONFIG_KSU_SUSFS
        // susfs: hide the sys_enter mark from processes marked no-su
        // (upstream susfs variant reports 0 for a no-su current process)
        if (ret > 0 && susfs_is_current_proc_no_su())
            ret = 0;
#endif
        cmd.result = (u32)ret;
        break;
    }""")
open(p, "w").write(s)
print("   ok")
PY

echo "PORT DONE"
echo "== sanity: susfs references now present =="
grep -c "susfs" core/init.c hook/setuid_hook.c selinux/rules.c supercall/dispatch.c selinux/sepolicy.c selinux/selinux.c manager/pkg_observer.c Kconfig Makefile 2>/dev/null
