// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * priority_uid_filter - hide app UIDs from the priority/ioprio syscalls.
 *
 * Upstream susfs v2.4.0 added CMD_SUSFS_SET_PRIORITY_UID_FILTER.  Apps abuse
 * getpriority()/setpriority()/ioprio_get()/ioprio_set() with a target UID to
 * probe whether another app exists (the kernel returns -ESRCH when no process
 * belongs to that user).  When the calling process is an app (uid >= 10000)
 * and the *target* UID is on the filter list, upstream makes the syscall take
 * the "no such user" path; we do the same by short-circuiting it with -ESRCH.
 *
 * The target UID is only meaningful for the "user" variant of each syscall:
 *   setpriority/getpriority : which == PRIO_USER        (2)
 *   ioprio_set/ioprio_get   : which == IOPRIO_WHO_USER  (3)
 * and the filter never applies when the caller queries its own uid, matching
 * upstream's `else if (!uid_eq(uid, cred->uid))` guard.
 *
 * Like the sus_path filter, package names are resolved to UIDs by ksu_susfs
 * (a KPM cannot enter the KernelSU SELinux domain to read packages.list).
 */
#include <compiler.h>
#include <kpmodule.h>
#include <hook.h>
#include <kallsyms.h>
#include <log.h>
#include <linux/printk.h>
#include <linux/string.h>
#include <linux/spinlock.h>
#include <uapi/asm-generic/errno.h>
#include <kputils.h>
#include <syscall.h>

#include "../include/susfs_kpm.h"

#ifndef __NR_ioprio_set
#define __NR_ioprio_set  30
#endif
#ifndef __NR_ioprio_get
#define __NR_ioprio_get  31
#endif
#ifndef __NR_setpriority
#define __NR_setpriority 140
#endif
#ifndef __NR_getpriority
#define __NR_getpriority 141
#endif

#define PRIO_USER_WHICH         2   /* kernel/sys.c: PRIO_USER */
#define IOPRIO_WHO_USER_WHICH   3   /* block/ioprio.c: IOPRIO_WHO_USER */

#define PF_UID_MIN   10000
#define PF_UID_MAX   19999
#define PF_UID_NUM   (PF_UID_MAX - PF_UID_MIN + 1)
#define PF_UID_LONGS ((PF_UID_NUM + 63) / 64)

struct pf_bitmap {
    struct pf_bitmap *next;
    unsigned long bits[PF_UID_LONGS];
};

static struct pf_bitmap *pf_filter;   /* published pointer */
static struct pf_bitmap *pf_all;      /* retained until cleanup */
static DEFINE_SPINLOCK(pf_lock);

static int pf_test(const struct pf_bitmap *bm, unsigned int app_id)
{
    unsigned int bit;

    if (!bm || app_id < PF_UID_MIN || app_id > PF_UID_MAX) return 0;
    bit = app_id - PF_UID_MIN;
    return (int)((bm->bits[bit >> 6] >> (bit & 63)) & 1UL);
}

static void pf_syscall_before(hook_fargs8_t *args, void *udata)
{
    int user_which = (int)(long)udata;
    int which = (int)syscall_argn(args, 0);
    unsigned int who = (unsigned int)syscall_argn(args, 1);
    unsigned int cur_app = (unsigned int)current_uid() % 100000;
    unsigned int tgt_app = who % 100000;
    struct pf_bitmap *bm;

    if (cur_app < PF_UID_MIN) return;
    if (which != user_which) return;
    if (tgt_app == cur_app) return;

    bm = __atomic_load_n(&pf_filter, __ATOMIC_ACQUIRE);
    if (!pf_test(bm, tgt_app)) return;

    args->skip_origin = 1;
    args->ret = (uint64_t)(long)-ESRCH;
}

/* Parse a comma-separated numeric UID list; empty items are ignored, an
 * invalid or out-of-range item rejects the whole update. */
int susfs_set_priority_uid_filter(const char *uid_csv)
{
    struct pf_bitmap *bm;
    const char *p = uid_csv;

    if (!p) return -EINVAL;

    bm = susfs_kzalloc(sizeof(*bm), SUSFS_GFP_KERNEL);
    if (!bm) return -ENOMEM;

    while (*p) {
        unsigned long v = 0;
        int digits = 0;

        while (*p == ' ' || *p == '\t' || *p == ',') p++;
        if (!*p) break;
        while (*p >= '0' && *p <= '9') {
            v = v * 10 + (unsigned long)(*p - '0');
            p++;
            digits = 1;
        }
        if (!digits || v < PF_UID_MIN || v > PF_UID_MAX) {
            susfs_kfree(bm);
            return -EINVAL;
        }
        {
            unsigned int bit = (unsigned int)(v - PF_UID_MIN);
            bm->bits[bit >> 6] |= 1UL << (bit & 63);
        }
        while (*p == ' ' || *p == '\t') p++;
        if (*p && *p != ',') {
            susfs_kfree(bm);
            return -EINVAL;
        }
    }

    susfs__raw_spin_lock(&pf_lock);
    bm->next = pf_all;
    pf_all = bm;
    susfs__raw_spin_unlock(&pf_lock);
    __atomic_store_n(&pf_filter, bm, __ATOMIC_RELEASE);

    logki("susfs_kpm: set_priority_uid_filter: %s\n", uid_csv);
    return 0;
}

static const struct {
    int nr;
    int user_which;
} pf_hooks[] = {
    { __NR_ioprio_set, IOPRIO_WHO_USER_WHICH },
    { __NR_ioprio_get, IOPRIO_WHO_USER_WHICH },
    { __NR_setpriority, PRIO_USER_WHICH },
    { __NR_getpriority, PRIO_USER_WHICH },
};

int susfs_priority_uid_filter_init_hooks(void)
{
    int i, rc = 0;

    for (i = 0; i < (int)(sizeof(pf_hooks) / sizeof(pf_hooks[0])); i++) {
        int err = susfs_hook_syscalln(pf_hooks[i].nr, 3,
                                      (void *)pf_syscall_before, 0,
                                      (void *)(long)pf_hooks[i].user_which);
        if (err != HOOK_NO_ERR) {
            logke("susfs_kpm: priority_uid_filter: hook syscall %d failed: %d\n",
                  pf_hooks[i].nr, err);
            rc = err;
        }
    }

    if (susfs_printk) {
        susfs_printk("susfs_kpm: priority_uid_filter hooked "
                     "(syscalls=%d %s)\n",
                     (int)(sizeof(pf_hooks) / sizeof(pf_hooks[0])),
                     rc ? "partially" : "ok");
    }
    return rc;
}

void susfs_priority_uid_filter_cleanup(void)
{
    int i;

    for (i = 0; i < (int)(sizeof(pf_hooks) / sizeof(pf_hooks[0])); i++)
        susfs_unhook_syscalln(pf_hooks[i].nr, (void *)pf_syscall_before, 0);

    __atomic_store_n(&pf_filter, (struct pf_bitmap *)0, __ATOMIC_RELEASE);
    susfs__raw_spin_lock(&pf_lock);
    {
        struct pf_bitmap *b, *bn;
        for (b = pf_all; b; b = bn) {
            bn = b->next;
            susfs_kfree(b);
        }
        pf_all = 0;
    }
    susfs__raw_spin_unlock(&pf_lock);
}
