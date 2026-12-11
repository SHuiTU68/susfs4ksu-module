/*
 * kernel_call.h - upstream wire protocol for a standalone susfs kernel patch.
 *
 * The KPM build of ksu_susfs talks to susfs_kpm over the __NR_kcmp text
 * channel (kpm_call.h).  A kernel built with the standalone
 * susfs_standalone_*.patch implements the *upstream* control channel instead:
 *
 *   reboot(0xDEADBEEF, 0xFAFAFAFA, cmd, &info)
 *
 * intercepted in kernel/reboot.c before the normal reboot permission checks.
 * This header rebuilds the upstream structs from the same text protocol the
 * KPM uses, so one binary works against either backend:
 *
 *   - kcmp channel answers        -> KPM handles the command (full or companion)
 *   - kcmp returns -ENOSYS        -> KPM is in companion mode, ask the kernel
 *   - kcmp is not hooked          -> no KPM, ask the kernel
 *
 * Returning -ENOSYS from kernel_susfs_send() means "this kernel patch does not
 * implement that command" (either the command really is unsupported, or the
 * corresponding CONFIG_APSUSFS_* option is disabled).
 *
 * IMPORTANT: struct layouts and SUSFS_* sizes must stay byte-identical to
 * include/linux/susfs.h in the kernel patch.  They are reproduced here instead
 * of shared because userspace cannot include kernel headers.
 */
#ifndef KERNEL_CALL_H
#define KERNEL_CALL_H

#include <unistd.h>
#include <sys/syscall.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <stdio.h>

#include <susfs_defs.h>
#include <susfs_cmds.h>

/* ===== kernel ABI constants (include/linux/susfs.h) ===== */
#define SUSFS_FAKE_CMDLINE_OR_BOOTCONFIG_SIZE 8192
#define SUSFS_ENABLED_FEATURES_SIZE 8192
#define SUSFS_APP_STR_BUF_SIZE 65535
#define SUSFS_MAX_VERSION_BUFSIZE 16
#define SUSFS_MAX_VARIANT_BUFSIZE 16

/* ===== kernel ABI structs ===== */
struct k_st_susfs_sus_path {
	char target_pathname[SUSFS_MAX_LEN_PATHNAME];
	int err;
};

struct k_st_susfs_sus_path_uid_filter {
	char app_strings[SUSFS_APP_STR_BUF_SIZE];
	int err;
};

struct k_st_susfs_hide_sus_mnts_for_non_su_procs {
	bool enabled;
	int err;
};

/* add_sus_mount: hide one mount path from non-su processes. */
struct k_st_susfs_sus_mount {
	char target_pathname[SUSFS_MAX_LEN_PATHNAME];
	int err;
};

/* add_try_umount: hide, and with mnt_mode=1 also detach the mount in the
 * caller's mount namespace.  Byte-identical to the stock susfs ABI. */
struct k_st_susfs_try_umount {
	char target_pathname[SUSFS_MAX_LEN_PATHNAME];
	int mnt_mode;
	int err;
};

struct k_st_susfs_sus_kstat {
	bool is_statically;
	unsigned long target_ino;
	char target_pathname[SUSFS_MAX_LEN_PATHNAME];
	unsigned long spoofed_ino;
	unsigned long spoofed_dev;
	unsigned int spoofed_nlink;
	long long spoofed_size;
	long spoofed_atime_tv_sec;
	unsigned long spoofed_atime_tv_nsec;
	long spoofed_mtime_tv_sec;
	unsigned long spoofed_mtime_tv_nsec;
	long spoofed_ctime_tv_sec;
	unsigned long spoofed_ctime_tv_nsec;
	long long spoofed_blocks;
	long spoofed_blksize;
	int flags;
	int err;
};

struct k_st_susfs_uname {
	char release[65];	/* __NEW_UTS_LEN + 1 */
	char version[65];
	int err;
};

struct k_st_susfs_log {
	bool enabled;
	int err;
};

struct k_st_susfs_spoof_cmdline_or_bootconfig {
	char fake_cmdline_or_bootconfig[SUSFS_FAKE_CMDLINE_OR_BOOTCONFIG_SIZE];
	int err;
};

struct k_st_susfs_open_redirect {
	char target_pathname[SUSFS_MAX_LEN_PATHNAME];
	char redirected_pathname[SUSFS_MAX_LEN_PATHNAME];
	int uid_scheme;
	int err;
};

struct k_st_susfs_sus_map {
	char target_pathname[SUSFS_MAX_LEN_PATHNAME];
	int err;
};

struct k_st_susfs_priority_uid_filter {
	char app_strings[SUSFS_APP_STR_BUF_SIZE];
	int err;
};

struct k_st_susfs_avc_log_spoofing {
	bool enabled;
	int err;
};

struct k_st_susfs_enabled_features {
	char enabled_features[SUSFS_ENABLED_FEATURES_SIZE];
	int err;
};

struct k_st_susfs_variant {
	char susfs_variant[16];
	int err;
};

struct k_st_susfs_version {
	char susfs_version[16];
	int err;
};

/* ===== text protocol helpers ===== */

/* Split "a|b|c" in place.  Returns the number of fields (>=1). */
static inline int kc_split_fields(char *s, char *fields[], int max)
{
	int n = 1;
	if (max < 1) return 0;
	fields[0] = s;
	while (*s && n < max) {
		if (*s == '|') {
			*s = '\0';
			fields[n++] = s + 1;
		}
		s++;
	}
	return n;
}

/* One upstream command.  `args` is the text after the leading "CMD|"
 * (may be empty).  Returns 0 on success, a negative errno otherwise;
 * -ENOSYS means the running kernel does not implement the command. */
static inline int kernel_susfs_send(unsigned int cmd, const char *args)
{
	char buf[8192];
	char *f[20];
	int n;
	long ret;
	int err = ERR_CMD_NOT_SUPPORTED;

	if (!args) args = "";
	snprintf(buf, sizeof(buf), "%s", args);
	n = kc_split_fields(buf, f, 20);

	switch (cmd) {
	case CMD_SUSFS_ADD_SUS_PATH:
	case CMD_SUSFS_ADD_SUS_PATH_LOOP:
	case CMD_SUSFS_ADD_SUS_MAP: {
		struct k_st_susfs_sus_path info = {0};
		if (n < 1) return -EINVAL;
		snprintf(info.target_pathname, sizeof(info.target_pathname), "%s", f[0]);
		info.err = ERR_CMD_NOT_SUPPORTED;
		ret = syscall(SYS_reboot, KSU_INSTALL_MAGIC1, SUSFS_MAGIC,
			      cmd, &info);
		if (ret == -1) return -ENOSYS;
		err = info.err;
		break;
	}
	case CMD_SUSFS_SET_SUS_PATH_UID_FILTER:
	case CMD_SUSFS_SET_PRIORITY_UID_FILTER: {
		/* Field 0 is the resolved uid CSV (KPM protocol); field 1, when
		 * present, is the original package-name list the kernel parser
		 * expects.  The CLI sends both. */
		const char *apps = (n >= 2) ? f[1] : f[0];
		struct k_st_susfs_sus_path_uid_filter *info;
		info = (struct k_st_susfs_sus_path_uid_filter *)
			calloc(1, sizeof(*info));
		if (!info) return -ENOMEM;
		snprintf(info->app_strings, sizeof(info->app_strings), "%s", apps);
		info->err = ERR_CMD_NOT_SUPPORTED;
		ret = syscall(SYS_reboot, KSU_INSTALL_MAGIC1, SUSFS_MAGIC,
			      cmd, info);
		err = (ret == -1) ? -ENOSYS : info->err;
		free(info);
		break;
	}
	case CMD_SUSFS_HIDE_SUS_MNTS_FOR_NON_SU_PROCS: {
		struct k_st_susfs_hide_sus_mnts_for_non_su_procs info = {0};
		info.enabled = n >= 1 && atoi(f[0]) != 0;
		info.err = ERR_CMD_NOT_SUPPORTED;
		ret = syscall(SYS_reboot, KSU_INSTALL_MAGIC1, SUSFS_MAGIC,
			      cmd, &info);
		if (ret == -1) return -ENOSYS;
		err = info.err;
		break;
	}
	case CMD_SUSFS_ADD_SUS_MOUNT: {
		struct k_st_susfs_sus_mount info = {0};
		if (n < 1) return -EINVAL;
		snprintf(info.target_pathname, sizeof(info.target_pathname), "%s", f[0]);
		info.err = ERR_CMD_NOT_SUPPORTED;
		ret = syscall(SYS_reboot, KSU_INSTALL_MAGIC1, SUSFS_MAGIC,
			      cmd, &info);
		if (ret == -1) return -ENOSYS;
		err = info.err;
		break;
	}
	case CMD_SUSFS_ADD_TRY_UMOUNT: {
		struct k_st_susfs_try_umount info = {0};
		if (n < 2) return -EINVAL;
		snprintf(info.target_pathname, sizeof(info.target_pathname), "%s", f[0]);
		info.mnt_mode = (int)strtol(f[1], NULL, 10);
		info.err = ERR_CMD_NOT_SUPPORTED;
		ret = syscall(SYS_reboot, KSU_INSTALL_MAGIC1, SUSFS_MAGIC,
			      cmd, &info);
		if (ret == -1) return -ENOSYS;
		err = info.err;
		break;
	}
	case CMD_SUSFS_UMOUNT_FOR_ZYGOTE_ISO_SERVICE: {
		/* Same layout as the log toggles (bool + int). */
		struct k_st_susfs_log info = {0};
		info.enabled = n >= 1 && atoi(f[0]) != 0;
		info.err = ERR_CMD_NOT_SUPPORTED;
		ret = syscall(SYS_reboot, KSU_INSTALL_MAGIC1, SUSFS_MAGIC,
			      cmd, &info);
		if (ret == -1) return -ENOSYS;
		err = info.err;
		break;
	}
	case CMD_SUSFS_AUTO_ADD_TRY_UMOUNT_FOR_BIND_MOUNT: {
		/* No payload: the kernel either scans or acknowledges. */
		ret = syscall(SYS_reboot, KSU_INSTALL_MAGIC1, SUSFS_MAGIC,
			      cmd, NULL);
		err = (ret == -1) ? -ENOSYS : 0;
		break;
	}
	case CMD_SUSFS_ADD_SUS_KSTAT:
	case CMD_SUSFS_ADD_SUS_KSTAT_STATICALLY:
	case CMD_SUSFS_UPDATE_SUS_KSTAT: {
		/* path|target_ino|ino|dev|nlink|size|atime|atime_ns|
		 * mtime|mtime_ns|ctime|ctime_ns|blocks|blksize|flags */
		struct k_st_susfs_sus_kstat info = {0};
		if (n < 15) return -EINVAL;
		info.is_statically = (cmd == CMD_SUSFS_ADD_SUS_KSTAT_STATICALLY);
		snprintf(info.target_pathname, sizeof(info.target_pathname), "%s", f[0]);
		info.target_ino = strtoul(f[1], NULL, 10);
		info.spoofed_ino = strtoul(f[2], NULL, 10);
		info.spoofed_dev = strtoul(f[3], NULL, 10);
		info.spoofed_nlink = (unsigned int)strtoul(f[4], NULL, 10);
		info.spoofed_size = (long long)strtoll(f[5], NULL, 10);
		info.spoofed_atime_tv_sec = strtol(f[6], NULL, 10);
		info.spoofed_atime_tv_nsec = strtoul(f[7], NULL, 10);
		info.spoofed_mtime_tv_sec = strtol(f[8], NULL, 10);
		info.spoofed_mtime_tv_nsec = strtoul(f[9], NULL, 10);
		info.spoofed_ctime_tv_sec = strtol(f[10], NULL, 10);
		info.spoofed_ctime_tv_nsec = strtoul(f[11], NULL, 10);
		info.spoofed_blocks = (long long)strtoll(f[12], NULL, 10);
		info.spoofed_blksize = strtol(f[13], NULL, 10);
		info.flags = (int)strtol(f[14], NULL, 10);
		info.err = ERR_CMD_NOT_SUPPORTED;
		ret = syscall(SYS_reboot, KSU_INSTALL_MAGIC1, SUSFS_MAGIC,
			      cmd, &info);
		if (ret == -1) return -ENOSYS;
		err = info.err;
		break;
	}
	case CMD_SUSFS_SET_UNAME: {
		struct k_st_susfs_uname info = {0};
		if (n < 2) return -EINVAL;
		snprintf(info.release, sizeof(info.release), "%s", f[0]);
		snprintf(info.version, sizeof(info.version), "%s", f[1]);
		info.err = ERR_CMD_NOT_SUPPORTED;
		ret = syscall(SYS_reboot, KSU_INSTALL_MAGIC1, SUSFS_MAGIC,
			      cmd, &info);
		if (ret == -1) return -ENOSYS;
		err = info.err;
		break;
	}
	case CMD_SUSFS_ENABLE_LOG:
	case CMD_SUSFS_ENABLE_AVC_LOG_SPOOFING: {
		/* The two structs have identical layout (bool + int). */
		struct k_st_susfs_log info = {0};
		info.enabled = n >= 1 && atoi(f[0]) != 0;
		info.err = ERR_CMD_NOT_SUPPORTED;
		ret = syscall(SYS_reboot, KSU_INSTALL_MAGIC1, SUSFS_MAGIC,
			      cmd, &info);
		if (ret == -1) return -ENOSYS;
		err = info.err;
		break;
	}
	case CMD_SUSFS_SET_CMDLINE_OR_BOOTCONFIG: {
		struct k_st_susfs_spoof_cmdline_or_bootconfig *info;
		info = (struct k_st_susfs_spoof_cmdline_or_bootconfig *)
			calloc(1, sizeof(*info));
		if (!info) return -ENOMEM;
		if (n >= 1)
			snprintf(info->fake_cmdline_or_bootconfig,
				 sizeof(info->fake_cmdline_or_bootconfig),
				 "%s", f[0]);
		info->err = ERR_CMD_NOT_SUPPORTED;
		ret = syscall(SYS_reboot, KSU_INSTALL_MAGIC1, SUSFS_MAGIC,
			      cmd, info);
		err = (ret == -1) ? -ENOSYS : info->err;
		free(info);
		break;
	}
	case CMD_SUSFS_ADD_OPEN_REDIRECT: {
		struct k_st_susfs_open_redirect info = {0};
		if (n < 3) return -EINVAL;
		snprintf(info.target_pathname, sizeof(info.target_pathname), "%s", f[0]);
		snprintf(info.redirected_pathname, sizeof(info.redirected_pathname), "%s", f[1]);
		info.uid_scheme = (int)strtol(f[2], NULL, 10);
		info.err = ERR_CMD_NOT_SUPPORTED;
		ret = syscall(SYS_reboot, KSU_INSTALL_MAGIC1, SUSFS_MAGIC,
			      cmd, &info);
		if (ret == -1) return -ENOSYS;
		err = info.err;
		break;
	}
	default:
		/* Commands neither backend implements (Android data root path,
		 * sdcard root path, sus_su, ...). */
		return -ENOSYS;
	}

	if (err == 0) return 0;
	if (err == ERR_CMD_NOT_SUPPORTED) return -ENOSYS;
	return err;
}

/* Entry point used by kpm_control(): parses the leading hex command out of the
 * text protocol.  out_msg is only used for the show commands. */
static inline long kernel_susfs_send_text(const char *ctl_args,
					  char *out_msg, long outlen)
{
	unsigned int cmd;
	char *end = NULL;
	const char *args;

	if (!ctl_args || !*ctl_args) return -EINVAL;
	cmd = (unsigned int)strtoul(ctl_args, &end, 16);
	if (end == ctl_args) return -EINVAL;
	if (*end == '|') args = end + 1;
	else if (*end == '\0') args = "";
	else return -EINVAL;

	if (cmd == CMD_SUSFS_SHOW_VERSION || cmd == CMD_SUSFS_SHOW_VARIANT ||
	    cmd == CMD_SUSFS_SHOW_ENABLED_FEATURES) {
		if (!out_msg || outlen <= 0) return -EINVAL;
		out_msg[0] = '\0';
		if (cmd == CMD_SUSFS_SHOW_VERSION) {
			struct k_st_susfs_version info = {0};
			long ret;
			info.err = ERR_CMD_NOT_SUPPORTED;
			ret = syscall(SYS_reboot, KSU_INSTALL_MAGIC1, SUSFS_MAGIC,
				      cmd, &info);
			if (ret == -1 || info.err != 0) return -ENOSYS;
			snprintf(out_msg, outlen, "%s", info.susfs_version);
			return 0;
		}
		if (cmd == CMD_SUSFS_SHOW_VARIANT) {
			struct k_st_susfs_variant info = {0};
			long ret;
			info.err = ERR_CMD_NOT_SUPPORTED;
			ret = syscall(SYS_reboot, KSU_INSTALL_MAGIC1, SUSFS_MAGIC,
				      cmd, &info);
			if (ret == -1 || info.err != 0) return -ENOSYS;
			snprintf(out_msg, outlen, "%s", info.susfs_variant);
			return 0;
		}
		{
			struct k_st_susfs_enabled_features *info;
			long ret;
			info = (struct k_st_susfs_enabled_features *)
				calloc(1, sizeof(*info));
			if (!info) return -ENOMEM;
			info->err = ERR_CMD_NOT_SUPPORTED;
			ret = syscall(SYS_reboot, KSU_INSTALL_MAGIC1, SUSFS_MAGIC,
				      cmd, info);
			if (ret == -1 || info->err != 0) {
				free(info);
				return -ENOSYS;
			}
			snprintf(out_msg, outlen, "%s", info->enabled_features);
			free(info);
			return 0;
		}
	}

	return kernel_susfs_send(cmd, args);
}

/* Direct show probe for show.c (which bypasses kpm_control). */
static inline int kernel_susfs_show(unsigned int cmd, char *out, size_t outlen)
{
	char text[32];

	if (!out || outlen == 0) return -EINVAL;
	snprintf(text, sizeof(text), "%X", cmd);
	out[0] = '\0';
	return (int)kernel_susfs_send_text(text, out, (long)outlen);
}

#endif /* KERNEL_CALL_H */
