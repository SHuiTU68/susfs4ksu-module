#ifndef SUSFS_UTILS_H
#define SUSFS_UTILS_H

#include <stdio.h>
#include <android/log.h>
#include <sys/stat.h>
#include <ctype.h>

int isNumeric(char* str);
int get_file_stat(char *pathname, struct stat* sb);
void print_help_banner(void);

/* Resolve a comma-separated list of Android package names to the
 * comma-separated numeric app UIDs (10000-19999) the KPM's uid filters use.
 *
 * Reads /data/system/packages.list (root-only, available after the package
 * manager has started).  Unknown packages, non-app UIDs and malformed lines are
 * skipped, matching upstream susfs's skip_failed=true behaviour.  'out' is
 * always NUL terminated; if nothing matches it stays empty.
 *
 * A KPM cannot switch to the KernelSU SELinux domain to read packages.list
 * itself, so this resolution happens in the userspace half and only the UIDs
 * cross the command channel.  Returns 0 on success, negative errno otherwise. */
int resolve_app_uids_csv(const char *app_csv, char *out, size_t outlen);


#endif // #ifndef SUSFS_UTILS_H
