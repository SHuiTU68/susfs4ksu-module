// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * selinux_hide - bridge to KernelPatch's built-in SELinux hiding feature.
 *
 * Upstream susfs v2.4.0 ships a selinux_hide implementation that lives in
 * KernelSU: at post-fs-data "before" it deep-copies the still-clean boot
 * sepolicy, and afterwards it answers app (uid >= 10000) queries to
 * /sys/fs/selinux/{context,access,status,policy} and the SELinux
 * setxattr/setprocattr LSM hooks against that snapshot, so apps cannot see
 * the manager's sepolicy modifications.
 *
 * On APatch that exact mechanism is already implemented inside KernelPatch
 * (kernel/patch/common/selinux_hide.c + selinux_sepolicy.c).  Re-implementing
 * it in a KPM is neither possible nor desirable:
 *   - the clean-policy snapshot has to be taken at post-fs-data "before",
 *     before the manager reloads the policy, and the snapshot helpers are not
 *     exported to KPMs;
 *   - installing a second set of selinuxfs/LSM hooks would fight KP's own.
 *
 * KernelPatch does export kp_control_feature_sc(const char __user *, int),
 * the same entry its supercall uses.  state < 0 queries, 0 disables, > 0
 * enables.  It reads the feature name from *userspace* (the caller is in
 * process context), so we pass the caller-provided out buffer as scratch
 * and write "selinux_hide" into it.  Any response the caller asked for was
 * already consumed by susfs_ctl0, so clobbering the buffer is safe.
 *
 * -EAGAIN from the enable path means KernelPatch never took the clean-policy
 * snapshot: /data/adb/ap/selinux_hide must exist at post-fs-data, so the user
 * has to create it (or enable SELinux hide in APatch Manager) and reboot.
 */
#include <compiler.h>
#include <kpmodule.h>
#include <hook.h>
#include <kallsyms.h>
#include <log.h>
#include <linux/printk.h>
#include <linux/string.h>
#include <uapi/asm-generic/errno.h>
#include <kputils.h>

#include "../include/susfs_kpm.h"

/* KernelPatch's export-table lookup; declared locally like susfs_kpm.c does
 * (it is imported at load time, see the comment there). */
extern unsigned long symbol_lookup_name(const char *name);

typedef long (*kp_control_feature_sc_t)(const char __user *uname, int state);

static kp_control_feature_sc_t kp_control_feature_sc_fn;

#define SH_NAME "selinux_hide"
#define SH_PARSE_ERR 2

static int sh_parse_state(const char *arg)
{
    if (!arg || !*arg) return -1;                       /* query */
    if (!strcmp(arg, "status") || !strcmp(arg, "query")) return -1;
    if (!strcmp(arg, "1") || !strcmp(arg, "on") ||
        !strcmp(arg, "true") || !strcmp(arg, "enable")) return 1;
    if (!strcmp(arg, "0") || !strcmp(arg, "off") ||
        !strcmp(arg, "false") || !strcmp(arg, "disable")) return 0;
    return SH_PARSE_ERR;
}

int susfs_selinux_hide_init(void)
{
    kp_control_feature_sc_fn =
        (kp_control_feature_sc_t)symbol_lookup_name("kp_control_feature_sc");
    if (!kp_control_feature_sc_fn) {
        logki("susfs_kpm: selinux_hide bridge unavailable "
              "(KernelPatch does not export kp_control_feature_sc)\n");
        return -ENOSYS;
    }
    logki("susfs_kpm: selinux_hide bridge ready (KernelPatch built-in)\n");
    return 0;
}

int susfs_selinux_hide_ctl(const char *arg, void *scratch, int scratch_len)
{
    int state, rc, n;

    if (!kp_control_feature_sc_fn) return -ENOSYS;
    if (!scratch || scratch_len < (int)sizeof(SH_NAME)) return -EINVAL;

    state = sh_parse_state(arg);
    if (state == SH_PARSE_ERR) return -EINVAL;

    n = compat_copy_to_user((void __user *)scratch, SH_NAME, sizeof(SH_NAME));
    if (n != (int)sizeof(SH_NAME)) return -EFAULT;

    rc = (int)kp_control_feature_sc_fn((const char __user *)scratch, state);

    if (state < 0)
        logki("susfs_kpm: selinux_hide status: %d\n", rc);
    else
        logki("susfs_kpm: selinux_hide %s: rc=%d\n",
              state ? "enable" : "disable", rc);
    return rc;
}
